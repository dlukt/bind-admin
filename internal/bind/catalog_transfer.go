package bind

import (
	"context"
	"net"
	"time"

	"github.com/miekg/dns"
)

// No file is required for a catalog zone. Read it through the same
// operator-configured view route used for other DNS observations, subject
// to the DNS server's existing transfer ACL.
func (b *Instance) transferCatalog(ctx context.Context, id ZoneID, reader *catalogReader) error {
	target, err := b.dnsViewTarget(id)
	if err != nil {
		return ErrCatalogTransfer
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	client := dns.Client{Net: "tcp", Timeout: time.Second}
	if target.Source.IsValid() {
		client.Dialer = &net.Dialer{LocalAddr: &net.TCPAddr{IP: target.Source.AsSlice(), Zone: target.Source.Zone()}, Timeout: time.Second}
	}
	conn, err := client.DialContext(ctx, target.Address.String())
	if err != nil {
		return ErrCatalogTransfer
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	query := new(dns.Msg).SetAxfr(id.Name)
	query.Question[0].Qclass = reader.class
	transfer := dns.Transfer{Conn: conn, ReadTimeout: time.Second, WriteTimeout: time.Second}
	records, err := transfer.In(query, target.Address.String())
	if err != nil {
		return ErrCatalogTransfer
	}
	remaining := masterReadLimit
	var transferErr error
	for envelope := range records {
		if transferErr != nil {
			// A closed connection may yield a final error on the channel.
			continue
		}
		if envelope.Error != nil {
			transferErr = ErrCatalogTransfer
			continue
		}
		for _, record := range envelope.RR {
			remaining -= dns.Len(record)
			if remaining < 0 {
				transferErr = ErrMasterLimit
				_ = conn.Close()
				break
			}
			reader.add(record, Source{})
		}
	}
	return transferErr
}
