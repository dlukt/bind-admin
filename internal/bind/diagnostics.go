package bind

import (
	"context"
	"strconv"
	"strings"
	"unicode"

	"github.com/miekg/dns"
)

// DNSDiagnostic is a bounded display of an ordinary DNS QUERY response.
type DNSDiagnostic struct {
	Target        DNSViewTarget
	Name          string
	Type          string
	Code          string
	Authoritative bool
	Recursion     bool
	Answer        []string
	Authority     []string
	Additional    []string
	Limited       bool
}

func (b *Instance) QueryDNS(ctx context.Context, view, class, name, rrtype string) (DNSDiagnostic, error) {
	name, err := operationDNSName(name)
	typeCode, knownType := masterType(rrtype)
	if err != nil || !knownType || !validMasterType(typeCode) || len(rrtype) > 16 {
		return DNSDiagnostic{}, ErrOperationInput
	}
	inv, err := b.Inventory(ctx)
	if err != nil {
		return DNSDiagnostic{}, err
	}
	for _, candidate := range inv.Views {
		if candidate.Name != view || candidate.Class != class {
			continue
		}
		target, err := b.diagnosticTarget(candidate)
		if err != nil {
			return DNSDiagnostic{}, err
		}
		result := DNSDiagnostic{Target: target, Name: name, Type: dns.Type(typeCode).String()}
		classCode, _ := masterClass(class)
		reply, err := queryView(ctx, target, classCode, name, typeCode)
		if err != nil {
			return result, err
		}
		result.readReply(reply)
		return result, nil
	}
	return DNSDiagnostic{}, ErrDraftDNSTarget
}

func (b *Instance) diagnosticTarget(view View) (DNSViewTarget, error) {
	classCode, ok := masterClass(view.Class)
	if !ok || classCode == dns.ClassNONE || classCode == dns.ClassANY || classCode == 0 {
		return DNSViewTarget{}, ErrDraftDNSTarget
	}
	target, err := b.dnsViewTarget(ZoneID{View: view.Name, Class: view.Class})
	if err != nil || (target.View == "" && !view.Implicit) {
		return DNSViewTarget{}, ErrDraftDNSTarget
	}
	target.View, target.Class = view.Name, view.Class
	return target, nil
}

func (r *DNSDiagnostic) readReply(reply *dns.Msg) {
	r.Authoritative, r.Recursion = reply.Authoritative, reply.RecursionAvailable
	r.Code = dns.RcodeToString[reply.Rcode]
	if r.Code == "" {
		r.Code = "RCODE" + strconv.Itoa(reply.Rcode)
	}
	const maxRecords, maxBytes = 64, 16 << 10
	var count, size int
	for _, section := range []struct {
		records []dns.RR
		output  *[]string
	}{
		{reply.Answer, &r.Answer}, {reply.Ns, &r.Authority}, {reply.Extra, &r.Additional},
	} {
		for _, rr := range section.records {
			if !validMasterType(rr.Header().Rrtype) {
				continue
			}
			line := strings.Map(func(r rune) rune {
				if unicode.IsControl(r) && r != '\t' {
					return '�'
				}
				return r
			}, rr.String())
			if count == maxRecords || size+len(line) > maxBytes {
				r.Limited = true
				return
			}
			*section.output = append(*section.output, line)
			count++
			size += len(line)
		}
	}
}

// Destination identifies the listener and, when fixed by configuration, the
// source IP used to select the view.
func (t DNSViewTarget) Destination() string {
	if t.Source.IsValid() {
		return t.Source.String() + " → " + t.Address.String()
	}
	return t.Address.String()
}
