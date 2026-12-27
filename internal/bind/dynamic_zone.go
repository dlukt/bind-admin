package bind

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/dlukt/namedzone"
	"github.com/miekg/dns"
)

var (
	errDNSUpdateKeys     = errors.New("BIND_DNS_UPDATE_KEYS must assign a TSIG key name to each distinct zone, view and class")
	ErrDynamicKey        = errors.New("no usable TSIG key is configured for this dynamic zone")
	ErrDynamicKeyScope   = errors.New("a zonename used in multiple views requires a view-local TSIG key")
	ErrDynamicTransfer   = errors.New("authenticated transfer of the dynamic zone failed")
	ErrDynamicView       = errors.New("the live zone in the selected view could not be verified")
	ErrNotDynamicPrimary = errors.New("the target is not an eligible dynamic primary")
)

const (
	dynamicExchangeTimeout = 2 * time.Second
	dynamicSnapshotTimeout = 5 * time.Second
)

// DNSUpdateKey authorizes the adapter to use one BIND TSIG identity for a
// specific zone. Key is a name. The credential itself stays in BIND config.
type DNSUpdateKey struct {
	View  string `json:"view,omitempty"`
	Class string `json:"class,omitempty"`
	Zone  string `json:"zone"`
	Key   string `json:"key"`
}

func (key DNSUpdateKey) zoneID() ZoneID {
	return ZoneID{View: key.View, Class: key.Class, Name: key.Zone}
}

func validateDNSUpdateKeys(keys []DNSUpdateKey) error {
	zones := make(map[ZoneID]bool)
	type keyScope struct{ class, zone, key string }
	scopes := make(map[keyScope]bool)
	for i, entry := range keys {
		id, err := NewZoneID(entry.View, entry.Class, entry.Zone)
		if err != nil {
			return errDNSUpdateKeys
		}
		_, targetErr := rndcZoneArguments(id)
		class, classOK := masterClass(id.Class)
		key, keyErr := canonicalZoneName(entry.Key)
		scope := keyScope{id.Class, id.Name, key}
		if targetErr != nil || !classOK || class == 0 || class == dns.ClassANY || class == dns.ClassNONE ||
			keyErr != nil || !validPath(entry.Key) || zones[id] || scopes[scope] {
			return errDNSUpdateKeys
		}
		zones[id], scopes[scope] = true, true
		keys[i] = DNSUpdateKey{View: id.View, Class: id.Class, Zone: id.Name, Key: key}
	}
	return nil
}

// IsDynamicPrimary identifies independently configured primaries whose live
// records can use DNS UPDATE. BIND forwards updates to its unsigned source.
func (zone Zone) IsDynamicPrimary() bool {
	return zone.Type == namedzone.ZonePrimary && zone.InView == nil &&
		primaryHasUpdates(zone.EffectiveOptions) &&
		(!primaryHasSigning(zone.EffectiveOptions) || zone.InlineSigning && loadsMaster(zone))
}

type dynamicZone struct {
	zone      Zone
	directory string
	target    DNSViewTarget
	class     uint16
	key       string
	algo      string
	secret    string
}

func (b *Instance) dynamicZone(scan *configScan, inventory *Inventory, zone Zone) (dynamicZone, error) {
	var keyName string
	for _, entry := range b.cfg.DNSUpdateKeys {
		if entry.zoneID() == zone.ID {
			keyName = entry.Key
			break
		}
	}
	if keyName == "" {
		return dynamicZone{}, ErrDynamicKey
	}
	target, err := b.dnsViewTarget(zone.ID)
	if err != nil {
		return dynamicZone{}, err
	}
	class, ok := masterClass(zone.ID.Class)
	if !ok {
		return dynamicZone{}, ErrZoneClass
	}
	findKey := func(statements []configStatement) []configTSIGDeclaration {
		var selected []configTSIGDeclaration
		for _, key := range configTSIGDeclarations(statements) {
			if name, err := canonicalZoneName(key.name); err == nil && name == keyName {
				selected = append(selected, key)
			}
		}
		return selected
	}
	selected := findKey(scan.statements)
	outsideView := len(selected) != 0
	for _, stmt := range scan.statements {
		if stmt.keyword != "view" {
			continue
		}
		name, class, err := blockIdentity(stmt)
		if err != nil {
			continue
		}
		keys := findKey(stmt.body)
		if name == zone.ID.View && (class == zone.ID.Class || class == "" && zone.ID.Class == "IN") {
			selected = append(selected, keys...)
		} else if len(keys) != 0 {
			outsideView = true
		}
	}
	// The same SOA serial can be served in independent views. In that case
	// only the intended view should be able to sign a transfer or update.
	if outsideView && dynamicZoneNameShared(inventory, zone.ID) {
		return dynamicZone{}, ErrDynamicKeyScope
	}
	if len(selected) != 1 {
		return dynamicZone{}, ErrDynamicKey
	}
	key := selected[0]
	if _, err := b.resolveServiceFile(configServiceFile{kind: "key", path: key.secret.source().File}); err != nil {
		return dynamicZone{}, ErrDynamicKey
	}
	algorithm, algorithmErr := key.algorithm.word()
	algorithm = dns.CanonicalName(algorithm)
	secret, secretErr := key.secret.word()
	decoded, decodeErr := base64.StdEncoding.DecodeString(secret)
	defer clear(decoded)
	if algorithmErr != nil || secretErr != nil || decodeErr != nil || len(decoded) == 0 {
		return dynamicZone{}, ErrDynamicKey
	}
	switch algorithm {
	case dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512:
		return dynamicZone{zone: zone, directory: inventory.WorkingDirectory, target: target, class: class, key: keyName, algo: algorithm, secret: secret}, nil
	default:
		return dynamicZone{}, ErrDynamicKey
	}
}

func dynamicZoneNameShared(inventory *Inventory, id ZoneID) bool {
	for _, other := range inventory.Zones {
		if other.ID.View != id.View && other.ID.Class == id.Class && other.ID.Name == id.Name &&
			zoneDeclarationGroup(other.Type) == "" && (other.InView == nil || *other.InView != id) {
			return true
		}
	}
	return false
}

func (inventory *Inventory) dynamicPrimary(id ZoneID) (Zone, bool) {
	for _, zone := range inventory.FindZones(id) {
		if zone.IsDynamicPrimary() {
			return zone, true
		}
	}
	return Zone{}, false
}

func (z dynamicZone) dialer() *net.Dialer {
	dialer := &net.Dialer{Timeout: dynamicExchangeTimeout}
	if source := z.target.Source; source.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{IP: source.AsSlice(), Zone: source.Zone()}
	}
	return dialer
}

func (z dynamicZone) sign(msg *dns.Msg) {
	msg.SetTsig(z.key, z.algo, 300, time.Now().Unix())
}

func (z dynamicZone) secrets() map[string]string {
	return map[string]string{z.key: z.secret}
}

// ReadDynamicPrimary reads the update source and confirms the live view
// with an authenticated AXFR.
func (b *Instance) ReadDynamicPrimary(ctx context.Context, id ZoneID) (*MasterFile, error) {
	scan, err := b.scanConfig(ctx)
	if err != nil {
		return nil, err
	}
	inventory, err := scan.inventory(ctx)
	if err != nil {
		return nil, err
	}
	zone, ok := inventory.dynamicPrimary(id)
	if !ok {
		return nil, ErrNotDynamicPrimary
	}
	target, err := b.dynamicZone(scan, inventory, zone)
	if err != nil {
		return nil, err
	}
	snapshot, err := b.dynamicSnapshot(ctx, target)
	return snapshot.source, err
}

type dynamicZoneSnapshot struct {
	source, served *MasterFile
}

func (b *Instance) dynamicSnapshot(ctx context.Context, target dynamicZone) (dynamicZoneSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, dynamicSnapshotTimeout)
	defer cancel()
	served, err := target.transfer(ctx)
	if err != nil {
		return dynamicZoneSnapshot{}, err
	}
	source := served
	if target.zone.InlineSigning {
		source, err = b.readInlineUpdateSource(ctx, target.zone, target.directory)
		if err != nil {
			return dynamicZoneSnapshot{}, errors.Join(ErrInlineSigningSource, err)
		}
	}
	status, err := b.ZoneStatus(ctx, target.zone)
	if err != nil || status.Dynamic == nil || !*status.Dynamic ||
		source.SOASerial() == nil || status.Serial != *source.SOASerial() {
		return dynamicZoneSnapshot{}, ErrDynamicView
	}
	if target.zone.InlineSigning {
		if target.zone.verifyInlineSource(status) != nil || *status.SignedSerial != *served.SOASerial() {
			return dynamicZoneSnapshot{}, ErrDynamicView
		}
	} else if status.InlineSigned != nil && *status.InlineSigned {
		return dynamicZoneSnapshot{}, ErrDynamicView
	}
	return dynamicZoneSnapshot{source: source, served: served}, nil
}

func (z dynamicZone) transfer(ctx context.Context) (*MasterFile, error) {
	address := z.target.Address.String()
	conn, err := z.dialer().DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, ErrDynamicTransfer
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	question := new(dns.Msg).SetAxfr(z.zone.ID.Name)
	question.Question[0].Qclass = z.class
	z.sign(question)
	transfer := dns.Transfer{
		Conn: &dns.Conn{Conn: conn}, TsigSecret: z.secrets(), ReadTimeout: dynamicExchangeTimeout,
	}
	if err := conn.SetWriteDeadline(time.Now().Add(dynamicExchangeTimeout)); err != nil {
		return nil, ErrDynamicTransfer
	}
	envelopes, err := transfer.In(question, address)
	if err != nil {
		return nil, ErrDynamicTransfer
	}
	master := &MasterFile{id: z.zone.ID}
	var size int64
	for envelope := range envelopes {
		if err != nil {
			continue
		}
		if envelope.Error != nil {
			err = ErrDynamicTransfer
			continue
		}
		for _, record := range envelope.RR {
			size += int64(dns.Len(record))
			if size > masterReadLimit || len(master.records) > masterRecordLimit {
				err = ErrMasterLimit
				_ = conn.Close()
				break
			}
			record.Header().Name = dns.CanonicalName(record.Header().Name)
			master.records = append(master.records, masterRecord{rr: record})
		}
	}
	if err != nil {
		return nil, err
	}
	if len(master.records) < 3 {
		return nil, ErrDynamicTransfer
	}
	// AXFR brackets the zone with identical apex SOAs. Keep just the first.
	first, ok := master.records[0].rr.(*dns.SOA)
	if !ok || !strings.EqualFold(first.Hdr.Name, z.zone.ID.Name) ||
		!sameMasterRR(first, master.records[len(master.records)-1].rr) {
		return nil, ErrDynamicTransfer
	}
	master.records = master.records[:len(master.records)-1]
	if master.SOASerial() == nil || master.Validate() != nil {
		return nil, ErrDynamicTransfer
	}
	return master, nil
}
