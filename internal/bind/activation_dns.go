package bind

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

var (
	errDNSViewTargets = errors.New("BIND_DNS_TARGETS must specify distinct IP endpoints and optional source IPs for valid views and classes")
	ErrDraftDNSTarget = errors.New("no DNS verification target is configured for the view and class")
	ErrDraftDNSAnswer = errors.New("the authoritative DNS answer did not match the zone")
)

// DNSViewTarget is an operator-configured route to a view. Class defaults to
// IN. Address includes the DNS port. Source selects a local client address.
type DNSViewTarget struct {
	View    string         `json:"view"`
	Class   string         `json:"class,omitempty"`
	Address netip.AddrPort `json:"address"`
	Source  netip.Addr     `json:"source,omitempty"`
}

func validateDNSTargets(targets []DNSViewTarget) error {
	views := make(map[DraftView]bool)
	routes := make(map[struct {
		class   string
		address netip.AddrPort
		source  netip.Addr
	}]bool)
	for i := range targets {
		target := &targets[i]
		id, err := NewZoneID(target.View, target.Class, ".")
		_, validView := statusViewArgument(target.View)
		if err != nil || !validView || !dnsEndpointIP(target.Address.Addr()) || target.Address.Port() == 0 {
			return errDNSViewTargets
		}
		target.Class = id.Class
		target.Address = netip.AddrPortFrom(target.Address.Addr().Unmap(), target.Address.Port())
		if target.Source.IsValid() {
			target.Source = target.Source.Unmap()
			if !dnsEndpointIP(target.Source) || target.Source.Is4() != target.Address.Addr().Is4() {
				return errDNSViewTargets
			}
		}
		view := DraftView{Name: id.View, Class: id.Class}
		route := struct {
			class   string
			address netip.AddrPort
			source  netip.Addr
		}{id.Class, target.Address, target.Source}
		if views[view] || routes[route] {
			return errDNSViewTargets
		}
		views[view], routes[route] = true, true
	}
	return nil
}

func dnsEndpointIP(addr netip.Addr) bool {
	return addr.IsValid() && !addr.IsUnspecified() && !addr.IsMulticast() &&
		(!addr.Is4() || addr != netip.AddrFrom4([4]byte{255, 255, 255, 255}))
}

func (b *Instance) dnsViewTarget(id ZoneID) (DNSViewTarget, error) {
	for _, target := range b.cfg.DNSTargets {
		if target.View == id.View && target.Class == id.Class {
			return target, nil
		}
	}
	if id.View == DefaultView && id.Class == "IN" {
		return DNSViewTarget{Address: netip.MustParseAddrPort("127.0.0.1:53")}, nil
	}
	return DNSViewTarget{}, ErrDraftDNSTarget
}

func queryView(ctx context.Context, target DNSViewTarget, class uint16, owner string, rrtype uint16) (*dns.Msg, error) {
	msg := new(dns.Msg).SetQuestion(owner, rrtype)
	msg.RecursionDesired = false
	msg.Question[0].Qclass = class
	udp := dns.Client{Net: "udp", Timeout: time.Second}
	tcp := dns.Client{Net: "tcp", Timeout: time.Second}
	if target.Source.IsValid() {
		ip, zone := target.Source.AsSlice(), target.Source.Zone()
		udp.Dialer = &net.Dialer{LocalAddr: &net.UDPAddr{IP: ip, Zone: zone}, Timeout: time.Second}
		tcp.Dialer = &net.Dialer{LocalAddr: &net.TCPAddr{IP: ip, Zone: zone}, Timeout: time.Second}
	}
	response, _, err := udp.ExchangeContext(ctx, msg, target.Address.String())
	if err != nil {
		return nil, err
	}
	if response.Truncated {
		response, _, err = tcp.ExchangeContext(ctx, msg, target.Address.String())
		if err != nil {
			return nil, err
		}
	}
	if response.Truncated || !response.Response || response.Opcode != dns.OpcodeQuery ||
		len(response.Question) != 1 || response.Question[0] != msg.Question[0] {
		return nil, ErrDraftDNSAnswer
	}
	return response, nil
}

func matchingAnswer(msg *dns.Msg, owner string, class, rrtype uint16) []dns.RR {
	var records []dns.RR
	for _, rr := range msg.Answer {
		header := rr.Header()
		if header.Class == class && header.Rrtype == rrtype && dns.CanonicalName(header.Name) == owner {
			records = append(records, rr)
		}
	}
	return records
}
