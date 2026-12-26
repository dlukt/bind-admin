package http

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
)

// Config is the HTTP configuration. BaseURL is the public origin, and
// TrustedProxy is the address of the immediate HTTPS proxy when configured.
type Config struct {
	BaseURL      string
	TrustedProxy netip.Addr
	ReadGrants   access.Grants
	BIND         *bind.Instance // The entry point owns the instance lifetime.
}

// ConfigFromEnv reads the listen address, public origin, proxy and read grants.
func ConfigFromEnv(getenv func(string) string) (Config, string, error) {
	cfg := Config{BaseURL: getenv("BASE_URL")}
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "http://127.0.0.1:8080"
	}
	addr := getenv("ADDR")
	if strings.TrimSpace(addr) == "" {
		addr = "127.0.0.1:8080"
	}
	if raw := getenv("BIND_ADMIN_TRUSTED_PROXY"); raw != "" {
		proxy, err := netip.ParseAddr(raw)
		if err != nil || proxy.Zone() != "" || proxy.IsUnspecified() || proxy.IsMulticast() {
			return Config{}, "", fmt.Errorf("BIND_ADMIN_TRUSTED_PROXY must be a single proxy IP address")
		}
		cfg.TrustedProxy = proxy.Unmap()
	}

	var err error
	cfg.ReadGrants, err = access.ParseGrants(getenv("BIND_ADMIN_READ_GRANTS"))
	if err != nil {
		return Config{}, "", err
	}
	if _, err := cfg.origin(); err != nil {
		return Config{}, "", err
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return Config{}, "", fmt.Errorf("ADDR must specify a listen IP and port")
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return Config{}, "", fmt.Errorf("ADDR must specify a numeric port")
	}
	ip, _ := netip.ParseAddr(host)
	if !cfg.TrustedProxy.IsValid() && !ip.Unmap().IsLoopback() {
		return Config{}, "", fmt.Errorf("ADDR must use a loopback IP unless an HTTPS proxy is configured")
	}
	if host != "" && !ip.IsValid() {
		return Config{}, "", fmt.Errorf("ADDR must specify a listen IP and port")
	}
	return cfg, addr, nil
}

func (cfg Config) origin() (*url.URL, error) {
	base, err := parseBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.TrustedProxy.IsValid() {
		if cfg.TrustedProxy.Zone() != "" || cfg.TrustedProxy.IsUnspecified() ||
			cfg.TrustedProxy.IsMulticast() || base.Scheme != "https" {
			return nil, fmt.Errorf("BIND_ADMIN_TRUSTED_PROXY requires a proxy IP and an HTTPS BASE_URL")
		}
	} else if base.Scheme != "http" || !isLoopbackHost(base.Hostname()) {
		return nil, fmt.Errorf("BASE_URL must use HTTP on loopback or configure an HTTPS proxy with BIND_ADMIN_TRUSTED_PROXY")
	}
	return base, nil
}

func parseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") ||
		strings.Contains(u.Host, "%") || strings.HasSuffix(u.Host, ":") ||
		(u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("BASE_URL must be an absolute http(s) origin without userinfo, query, fragment, or path")
	}
	if port := u.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return nil, fmt.Errorf("BASE_URL has an invalid port")
		}
		if (u.Scheme == "http" && number == 80) || (u.Scheme == "https" && number == 443) {
			u.Host, _, _ = net.SplitHostPort(u.Host)
			if strings.Contains(u.Host, ":") {
				u.Host = "[" + u.Host + "]"
			}
		}
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = ""
	u.RawPath = ""
	return u, nil
}

func isLoopbackHost(host string) bool {
	ip, _ := netip.ParseAddr(host)
	return strings.EqualFold(host, "localhost") || ip.Unmap().IsLoopback()
}
