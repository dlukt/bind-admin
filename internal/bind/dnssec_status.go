package bind

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dlukt/namedzone"
	"github.com/miekg/dns"
)

var (
	ErrDNSSECZone     = errors.New("DNSSEC status requires a primary or secondary zone")
	ErrDNSSECNoPolicy = errors.New("BIND does not manage a DNSSEC policy for the running zone")
)

// DNSSECKeyState is the reported key-manager state. A nil flag denotes a
// field BIND did not report, for example zone signing on a KSK.
type DNSSECKeyState struct {
	Tag         uint16
	Algorithm   string
	Role        string
	Published   *bool
	KeySigning  *bool
	ZoneSigning *bool
	DSState     string
	Goal        string
	Rollover    string
	RolloverAt  string // BIND's local time as reported by RNDC.
}

type DNSSECPolicyStatus struct {
	Policy string
	Keys   []DNSSECKeyState
}

type DNSSECSigningRecord struct {
	State  string
	Target string
}

func (zone Zone) SupportsDNSSECStatus() bool {
	return zone.Type == namedzone.ZonePrimary || zone.Type == namedzone.ZoneSecondary
}

// DNSSECKeyStatus observes the exact class and view on the RNDC channel.
// Callers authorize the zone and resolve shared declarations like ZoneStatus.
func (b *Instance) DNSSECKeyStatus(ctx context.Context, zone Zone) (DNSSECPolicyStatus, error) {
	output, err := b.dnssecStatusCommand(ctx, zone, "dnssec", "-status")
	if err != nil {
		return DNSSECPolicyStatus{}, err
	}
	return readDNSSECPolicyStatus(output)
}

func (b *Instance) DNSSECSigningStatus(ctx context.Context, zone Zone) ([]DNSSECSigningRecord, error) {
	output, err := b.dnssecStatusCommand(ctx, zone, "signing", "-list")
	if err != nil {
		return nil, err
	}
	return readDNSSECSigningStatus(output)
}

func (b *Instance) dnssecStatusCommand(ctx context.Context, zone Zone, command, option string) (string, error) {
	if !zone.SupportsDNSSECStatus() {
		return "", ErrDNSSECZone
	}
	args, err := rndcZoneArguments(zone.ID)
	if err != nil {
		return "", err
	}
	return b.runRNDC(ctx, append([]string{command, option}, args...)...)
}

var dnssecKeyHeader = regexp.MustCompile(`^([0-9]{1,5}) \(([A-Z0-9-]{1,40})\), (CSK|KSK|ZSK|UNKNOWN|NOSIGN)$`)

func readDNSSECPolicyStatus(output string) (DNSSECPolicyStatus, error) {
	output = strings.TrimSpace(output)
	if output == "Zone does not have dnssec-policy" {
		return DNSSECPolicyStatus{}, ErrDNSSECNoPolicy
	}
	line, lines, _ := strings.Cut(output, "\n")
	policy, ok := strings.CutPrefix(line, "dnssec-policy: ")
	if !ok || !utf8.ValidString(policy) || !validPath(policy) || len(policy) > ConfigSettingValueLimit ||
		strings.HasSuffix(output, "Status output is truncated...") {
		return DNSSECPolicyStatus{}, ErrStatusOutput
	}
	currentTime, lines, _ := strings.Cut(lines, "\n")
	if !strings.HasPrefix(currentTime, "current time: ") {
		return DNSSECPolicyStatus{}, ErrStatusOutput
	}
	status := DNSSECPolicyStatus{Policy: policy}
	var key *DNSSECKeyState
	for line := range strings.SplitSeq(lines, "\n") {
		line = strings.TrimSpace(line)
		if key != nil {
			if state, at, ok := dnssecRolloverStatus(line); ok {
				key.Rollover, key.RolloverAt = state, at
				continue
			}
		}
		name, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		if name == "key" {
			match := dnssecKeyHeader.FindStringSubmatch(value)
			if len(match) == 0 {
				return DNSSECPolicyStatus{}, ErrStatusOutput
			}
			tag, err := strconv.ParseUint(match[1], 10, 16)
			if err != nil {
				return DNSSECPolicyStatus{}, ErrStatusOutput
			}
			status.Keys = append(status.Keys, DNSSECKeyState{Tag: uint16(tag), Algorithm: match[2], Role: match[3]})
			key = &status.Keys[len(status.Keys)-1]
			continue
		}
		if key == nil {
			continue
		}
		word, _, _ := strings.Cut(value, " ")
		switch name {
		case "published":
			key.Published = statusBool(word)
		case "key signing":
			key.KeySigning = statusBool(word)
		case "zone signing":
			key.ZoneSigning = statusBool(word)
		case "- goal":
			switch word {
			case "hidden", "omnipresent":
				key.Goal = word
			}
		case "- ds":
			switch word {
			case "hidden", "rumoured", "omnipresent", "unretentive":
				key.DSState = word
			}
		}
	}
	for _, k := range status.Keys {
		if k.Published == nil {
			return DNSSECPolicyStatus{}, ErrStatusOutput
		}
	}
	return status, nil
}

func dnssecRolloverStatus(line string) (string, string, bool) {
	if line == "No rollover scheduled" {
		return "none", "", true
	}
	if line == "Key has been removed from the zone" {
		return "removed", "", true
	}
	for _, entry := range []struct{ prefix, state string }{
		{"Next rollover scheduled on ", "scheduled"},
		{"Rollover is due since ", "due"},
		{"Key will retire on ", "retiring"},
		{"Key is retired, will be removed on ", "retiring"},
	} {
		if value, found := strings.CutPrefix(line, entry.prefix); found {
			_, err := time.Parse(time.ANSIC, value)
			return entry.state, value, err == nil
		}
	}
	return "", "", false
}

var dnssecKeySigningRecord = regexp.MustCompile(`^(Done signing with|Signing with|Done removing signatures for|Removing signatures for) key ([0-9]{1,5}/[A-Z0-9-]{1,40})$`)
var dnssecChainSigningRecord = regexp.MustCompile(`^(Pending|Creating|Removing) (NSEC3 chain [0-9]{1,3} [0-9]{1,3} [0-9]{1,5} (?:-|[a-fA-F0-9]{2,510})(?: / creating NSEC chain)?)$`)

func readDNSSECSigningStatus(output string) ([]DNSSECSigningRecord, error) {
	output = strings.TrimSpace(output)
	if output == "No signing records found" {
		return nil, nil
	}
	var records []DNSSECSigningRecord
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		match := dnssecKeySigningRecord.FindStringSubmatch(line)
		if len(match) == 0 {
			match = dnssecChainSigningRecord.FindStringSubmatch(line)
		}
		if len(match) == 0 {
			return nil, ErrStatusOutput
		}
		records = append(records, DNSSECSigningRecord{State: match[1], Target: match[2]})
	}
	return records, nil
}

// algorithmID matches the DNS algorithm number used in a public DNSKEY.
func (key DNSSECKeyState) algorithmID() uint8 {
	switch key.Algorithm {
	case "NSEC3DSA":
		return dns.DSANSEC3SHA1
	case "NSEC3RSASHA1":
		return dns.RSASHA1NSEC3SHA1
	case "ECCGOST":
		return dns.ECCGOST
	}
	if id := dns.StringToAlgorithm[key.Algorithm]; id != 0 {
		return id
	}
	id, _ := strconv.ParseUint(key.Algorithm, 10, 8)
	return uint8(id)
}
