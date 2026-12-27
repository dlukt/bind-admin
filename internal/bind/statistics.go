package bind

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	statisticsTimeout   = 2 * time.Second
	statisticsBodyLimit = 256 << 10
)

var (
	ErrNoStatisticsChannel = errors.New("no BIND statistics channel is available on loopback")
	ErrStatisticsFormat    = errors.New("unrecognized BIND statistics format")
	errStatisticsHTTP      = errors.New("the BIND statistics request failed")
	errStatisticsNotFound  = errors.New("the statistics resource was not found")
)

type StatisticCounter struct {
	Name  string
	Value uint64
}

type StatisticGroup struct {
	Name     string
	Counters []StatisticCounter
}

type ServerStatistics struct {
	Endpoint  netip.AddrPort
	Started   time.Time
	Collected time.Time
	Groups    []StatisticGroup
}

var statisticsClient = &http.Client{
	Transport: &http.Transport{
		// Channels are local IP literals. This transport has no proxy and
		// closes connections so a refresh uses the current listener.
		DialContext:            (&net.Dialer{Timeout: statisticsTimeout}).DialContext,
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxConnsPerHost:        1,
		MaxResponseHeaderBytes: 16 << 10,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// ReadServerStatistics uses the first configured loopback or wildcard
// listener, and reads only the server-statistics resource.
func (b *Instance) ReadServerStatistics(ctx context.Context) (ServerStatistics, error) {
	ctx, cancel := context.WithTimeout(ctx, statisticsTimeout)
	defer cancel()
	listeners, err := b.StatisticsListeners(ctx)
	if err != nil {
		return ServerStatistics{}, err
	}
	for _, listener := range listeners {
		if endpoint := localStatisticsEndpoint(listener.Address); endpoint.IsValid() {
			stats, err := readServerStatistics(ctx, endpoint)
			stats.Endpoint = endpoint
			return stats, err
		}
	}
	return ServerStatistics{}, ErrNoStatisticsChannel
}

func localStatisticsEndpoint(listener netip.AddrPort) netip.AddrPort {
	address := listener.Addr().Unmap()
	switch address {
	case netip.IPv4Unspecified():
		address = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	case netip.IPv6Unspecified():
		address = netip.IPv6Loopback()
	}
	if !address.IsLoopback() || listener.Port() == 0 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(address, listener.Port())
}

func readServerStatistics(ctx context.Context, endpoint netip.AddrPort) (ServerStatistics, error) {
	body, err := statisticsBody(ctx, endpoint, "/json/v1/server", "application/json")
	if err == nil {
		return parseStatisticsJSON(body)
	}
	if !errors.Is(err, errStatisticsNotFound) {
		return ServerStatistics{}, err
	}
	body, err = statisticsBody(ctx, endpoint, "/xml/v3/server", "text/xml", "application/xml")
	if err != nil {
		return ServerStatistics{}, err
	}
	return parseStatisticsXML(body)
}

func statisticsBody(ctx context.Context, endpoint netip.AddrPort, path string, mediaTypes ...string) ([]byte, error) {
	target := url.URL{Scheme: "http", Host: endpoint.String(), Path: path}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	response, err := statisticsClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusNotFound:
		return nil, errStatisticsNotFound
	case http.StatusOK:
	default:
		return nil, errStatisticsHTTP
	}
	actual, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if !slices.Contains(mediaTypes, actual) {
		return nil, ErrStatisticsFormat
	}
	if response.ContentLength > statisticsBodyLimit {
		return nil, ErrOutputLimit
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, statisticsBodyLimit+1))
	if len(body) > statisticsBodyLimit {
		return nil, ErrOutputLimit
	}
	return body, err
}

type statisticGroup struct {
	jsonName string
	xmlName  string
	counters []string
}

// Keep browser output to a fixed set of server counters and timestamps.
// Channel metadata, zone/view names and arbitrary response strings stay local.
var statisticGroups = []statisticGroup{
	{"opcodes", "opcode", []string{"QUERY", "NOTIFY", "UPDATE"}},
	{"rcodes", "rcode", []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "NOTAUTH"}},
	{"qtypes", "qtype", []string{
		"A", "AAAA", "CAA", "CNAME", "DNSKEY", "DS", "HTTPS", "MX",
		"NS", "PTR", "SOA", "SRV", "SVCB", "TLSA", "TXT", "ANY",
	}},
	{"nsstats", "nsstat", []string{
		"Requestv4", "Requestv6", "ReqTCP", "Response", "QrySuccess", "QryAuthAns", "QryNoauthAns",
		"QryReferral", "QryNxrrset", "QryNXDOMAIN", "QrySERVFAIL", "QryRecursion", "AuthQryRej", "RecQryRej",
	}},
	{"zonestats", "zonestat", []string{
		"NotifyOutv4", "NotifyOutv6", "NotifyInv4", "NotifyInv6", "NotifyRej",
		"AXFRReqv4", "AXFRReqv6", "IXFRReqv4", "IXFRReqv6", "XfrSuccess", "XfrFail",
	}},
	{"resstats", "resstat", []string{
		"Queryv4", "Queryv6", "Responsev4", "Responsev6", "NXDOMAIN", "SERVFAIL", "QueryTimeout", "Retry",
	}},
}

func (stats *ServerStatistics) addGroup(group statisticGroup, values map[string]uint64) {
	selected := StatisticGroup{Name: group.jsonName}
	for _, name := range group.counters {
		if value := values[name]; value != 0 {
			selected.Counters = append(selected.Counters, StatisticCounter{Name: name, Value: value})
		}
	}
	if len(selected.Counters) != 0 {
		stats.Groups = append(stats.Groups, selected)
	}
}

func parseStatisticsJSON(body []byte) (ServerStatistics, error) {
	var stats ServerStatistics
	var fields map[string]json.RawMessage
	var version string
	if json.Unmarshal(body, &fields) != nil ||
		json.Unmarshal(fields["json-stats-version"], &version) != nil || !statisticsVersion(version, "1") ||
		json.Unmarshal(fields["boot-time"], &stats.Started) != nil || stats.Started.IsZero() ||
		json.Unmarshal(fields["current-time"], &stats.Collected) != nil || stats.Collected.IsZero() {
		return ServerStatistics{}, ErrStatisticsFormat
	}
	for _, group := range statisticGroups {
		if raw := fields[group.jsonName]; len(raw) != 0 {
			var values map[string]uint64
			if json.Unmarshal(raw, &values) != nil {
				return ServerStatistics{}, ErrStatisticsFormat
			}
			stats.addGroup(group, values)
		}
	}
	return stats, nil
}

func parseStatisticsXML(body []byte) (ServerStatistics, error) {
	var document struct {
		XMLName   xml.Name  `xml:"statistics"`
		Version   string    `xml:"version,attr"`
		Started   time.Time `xml:"server>boot-time"`
		Collected time.Time `xml:"server>current-time"`
		Groups    []struct {
			Name     string `xml:"type,attr"`
			Counters []struct {
				Name  string `xml:"name,attr"`
				Value uint64 `xml:",chardata"`
			} `xml:"counter"`
		} `xml:"server>counters"`
	}
	if xml.Unmarshal(body, &document) != nil || !statisticsVersion(document.Version, "3") ||
		document.Started.IsZero() || document.Collected.IsZero() {
		return ServerStatistics{}, ErrStatisticsFormat
	}
	stats := ServerStatistics{Started: document.Started, Collected: document.Collected}
	for _, group := range statisticGroups {
		for _, raw := range document.Groups {
			if raw.Name == group.xmlName {
				values := make(map[string]uint64, len(raw.Counters))
				for _, counter := range raw.Counters {
					values[counter.Name] = counter.Value
				}
				stats.addGroup(group, values)
				break
			}
		}
	}
	return stats, nil
}

func statisticsVersion(version, supportedMajor string) bool {
	major, minor, _ := strings.Cut(version, ".")
	_, err := strconv.ParseUint(minor, 10, 16)
	return major == supportedMajor && err == nil
}
