package bind

import (
	"context"
	"errors"
	"time"

	"github.com/dlukt/namedzone"
	"github.com/miekg/dns"
)

var (
	ErrDraftActivation = errors.New("BIND draft activation failed")
	ErrDraftLiveState  = errors.New("the running zone did not reach the expected state")
	ErrDraftRecovery   = errors.New("BIND draft requires manual recovery")
)

const (
	activationTimeout      = 30 * time.Second
	activationProbeTimeout = 5 * time.Second
	activationProbeDelay   = 100 * time.Millisecond
)

// DraftLiveActivationTimeout covers the activation and recovery phases of an
// installed draft. Each phase has its own command and verification deadline.
const DraftLiveActivationTimeout = 2 * activationTimeout

// DraftActivation reports file installation separately from RNDC and DNS
// observations. A failed operation may still have published candidate data.
type DraftActivation struct {
	Outcome   string
	FileState string
	Before    []DraftZoneObservation
	Attempted []DraftZoneObservation
	Restored  []DraftZoneObservation
	Failure   *DraftActivationError
	Recovery  *DraftRecovery
}

type DraftZoneObservation struct {
	Zone           ZoneID
	ControlState   string
	LoadedSerial   *uint32
	SignedSerial   *uint32
	DNSSerial      *uint32
	DNSVerified    bool
	Secondary      bool
	Kind           namedzone.ZoneType
	ResponsePolicy bool
}

// DraftActivationError identifies a failed operation without including raw
// RNDC or DNS output in the displayed error.
type DraftActivationError struct {
	Operation string
	Zone      ZoneID
	Path      string
	Err       error
}

func (e *DraftActivationError) Error() string {
	return "BIND activation operation failed: " + e.Operation
}
func (e *DraftActivationError) Unwrap() error { return e.Err }

func (b *Instance) observeDraftZone(ctx context.Context, target draftActivationZone) (DraftZoneObservation, error) {
	observation := DraftZoneObservation{
		Zone: target.ID, ControlState: "unknown", Secondary: target.Secondary, Kind: target.Kind, ResponsePolicy: target.ResponsePolicy,
	}
	kind := target.Kind
	if kind == "" {
		kind = namedzone.ZonePrimary
		if target.Secondary {
			kind = namedzone.ZoneSecondary
		}
	}
	status, err := b.ZoneStatus(ctx, Zone{ID: target.ID, Zone: namedzone.Zone{Type: kind}})
	switch {
	case err == nil:
		observation.ControlState = "loaded"
		if kind != namedzone.ZoneStaticStub {
			observation.LoadedSerial = new(status.Serial)
			observation.SignedSerial = status.SignedSerial
		}
	case errors.Is(err, errZoneAbsent):
		observation.ControlState = "absent"
	case errors.Is(err, ErrZoneUnloaded):
		observation.ControlState = "unloaded"
	default:
		return observation, err
	}
	return observation, nil
}

func (b *Instance) runDraftActivation(ctx context.Context, reconfigure bool, reload []ZoneID, zones []draftActivationZone) ([]DraftZoneObservation, error) {
	if reconfigure {
		if err := b.reconfigure(ctx); err != nil {
			return nil, &DraftActivationError{Operation: "reconfig", Err: err}
		}
	}
	for _, id := range reload {
		if err := b.reloadZone(ctx, id); err != nil {
			return nil, &DraftActivationError{Operation: "reload", Zone: id, Err: err}
		}
	}
	probe, cancel := context.WithTimeout(ctx, activationProbeTimeout)
	defer cancel()
	var previous []DraftZoneObservation
	var previousErr error
	for {
		observations, err := b.checkDraftActivation(probe, zones)
		if err == nil {
			return observations, nil
		}
		if probe.Err() != nil && previous != nil {
			return previous, previousErr
		}
		if !waitActivationProbe(probe) {
			return observations, err
		}
		previous, previousErr = observations, err
	}
}

func (b *Instance) reconfigure(ctx context.Context) error {
	if _, err := b.runRNDC(ctx, "reconfig"); err != nil {
		return err
	}
	return b.waitReconfigure(ctx, true)
}

func (b *Instance) reloadZone(ctx context.Context, id ZoneID) error {
	args, err := rndcZoneArguments(id)
	if err != nil {
		return err
	}
	_, err = b.runRNDC(ctx, append([]string{"reload"}, args...)...)
	return err
}

func (b *Instance) waitReconfigure(ctx context.Context, checkFailure bool) error {
	probe, cancel := context.WithTimeout(ctx, activationProbeTimeout)
	defer cancel()
	for {
		status, err := b.ServiceStatus(probe)
		if err != nil {
			return err
		}
		if !status.ReloadInProgress {
			if checkFailure && status.ReloadFailed {
				return ErrDraftLiveState
			}
			return nil
		}
		if !waitActivationProbe(probe) {
			return probe.Err()
		}
	}
}

func waitActivationProbe(ctx context.Context) bool {
	timer := time.NewTimer(activationProbeDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (b *Instance) checkDraftActivation(ctx context.Context, zones []draftActivationZone) ([]DraftZoneObservation, error) {
	observations := make([]DraftZoneObservation, 0, len(zones))
	var failure error
	for _, zone := range zones {
		observation, err := b.observeDraftZone(ctx, zone)
		switch {
		case err != nil:
		case zone.Secondary:
			err = verifySecondaryControl(observation, zone.After)
		case zone.Kind != "":
			err = verifyClassicControl(observation, zone.After)
		default:
			err = verifyDraftControl(observation, zone.After)
		}
		if err != nil && failure == nil {
			failure = &DraftActivationError{Operation: "zonestatus", Zone: zone.ID, Err: err}
		}
		if !zone.Secondary && zone.Kind == "" && !zone.ResponsePolicy {
			observation.DNSSerial, err = b.verifyDraftDNS(ctx, zone.ID, zone.After, observation.SignedSerial)
			observation.DNSVerified = err == nil
			if err != nil && failure == nil {
				failure = &DraftActivationError{Operation: "dns", Zone: zone.ID, Err: err}
			}
		}
		observations = append(observations, observation)
	}
	return observations, failure
}

// Configuration activation can finish before the first transfer. An unloaded
// secondary is already registered with the exact class and view.
func verifySecondaryControl(observation DraftZoneObservation, expected *activationZoneImage) error {
	if expected == nil && observation.ControlState == "absent" ||
		expected != nil && (observation.ControlState == "loaded" || observation.ControlState == "unloaded") {
		return nil
	}
	return ErrDraftLiveState
}

func verifyClassicControl(observation DraftZoneObservation, expected *activationZoneImage) error {
	if expected == nil && observation.ControlState == "absent" ||
		expected != nil && (observation.ControlState == "loaded" ||
			expected.AllowUnloaded && observation.ControlState == "unloaded") {
		return nil
	}
	return ErrDraftLiveState
}

func verifyDraftControl(observation DraftZoneObservation, expected *activationZoneImage) error {
	if expected == nil {
		if observation.ControlState == "absent" {
			return nil
		}
	} else if expected.SOA != nil && observation.LoadedSerial != nil &&
		*observation.LoadedSerial == expected.SOA.Serial && expected.InlineSigning == (observation.SignedSerial != nil) {
		return nil
	}
	return ErrDraftLiveState
}

func (b *Instance) verifyDraftDNS(ctx context.Context, id ZoneID, expected *activationZoneImage, signedSerial *uint32) (*uint32, error) {
	target, err := b.dnsViewTarget(id)
	if err != nil {
		return nil, err
	}
	class, ok := masterClass(id.Class)
	if !ok {
		return nil, ErrZoneStatusTarget
	}
	message, err := queryView(ctx, target, class, id.Name, dns.TypeSOA)
	if err != nil {
		return nil, err
	}
	var serial *uint32
	apices := matchingAnswer(message, id.Name, class, dns.TypeSOA)
	if message.Authoritative && len(apices) == 1 {
		serial = new(apices[0].(*dns.SOA).Serial)
	}
	if expected == nil {
		switch message.Rcode {
		case dns.RcodeSuccess, dns.RcodeNameError, dns.RcodeRefused, dns.RcodeNotAuth:
			if serial == nil {
				return nil, nil
			}
		}
		return serial, ErrDraftDNSAnswer
	}
	if expected.SOA == nil || message.Rcode != dns.RcodeSuccess || serial == nil {
		return serial, ErrDraftDNSAnswer
	}
	soa := *expected.SOA
	if expected.InlineSigning {
		// RNDC observes both databases. The signed serial may have advanced
		// again while the signer applied the unsigned candidate.
		if signedSerial == nil || *serial != *signedSerial ||
			*serial != soa.Serial && !serialAfter(*serial, soa.Serial) {
			return serial, ErrDraftDNSAnswer
		}
		soa.Serial = *serial
	}
	if !dns.IsDuplicate(&soa, apices[0]) {
		return serial, ErrDraftDNSAnswer
	}
	if witness := expected.Witness; witness != nil {
		return serial, verifyDNSWitness(ctx, target, class, witness)
	}
	return serial, nil
}

func verifyDNSWitness(ctx context.Context, target DNSViewTarget, class uint16, expected *activationRRset) error {
	message, err := queryView(ctx, target, class, expected.Owner, expected.Type)
	if err != nil {
		return err
	}
	answers := matchingAnswer(message, expected.Owner, class, expected.Type)
	if !message.Authoritative || len(answers) != len(expected.Records) {
		return ErrDraftDNSAnswer
	}
	if len(expected.Records) == 0 && message.Rcode == dns.RcodeNameError {
		return nil
	}
	if message.Rcode != dns.RcodeSuccess {
		return ErrDraftDNSAnswer
	}
	for _, record := range expected.Records {
		want, err := dns.NewRR(record)
		if err != nil {
			return ErrDraftDNSAnswer
		}
		found := false
		for i, answer := range answers {
			if dns.IsDuplicate(want, answer) && want.Header().Ttl == answer.Header().Ttl {
				answers[i] = answers[len(answers)-1]
				answers = answers[:len(answers)-1]
				found = true
				break
			}
		}
		if !found {
			return ErrDraftDNSAnswer
		}
	}
	return nil
}
