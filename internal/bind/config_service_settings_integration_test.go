//go:build bindintegration

package bind

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestIsolatedBindServiceSettings(t *testing.T) {
	cfg := isolatedBindConfig(t)
	cfg.WriteRoots = []string{cfg.WorkDir}
	b := openInstance(t, cfg)
	options := filepath.Join(cfg.WorkDir, "conf/options.conf")
	zonePath := filepath.Join(cfg.WorkDir, "conf/internal-zones.conf")
	t.Cleanup(func() {
		if _, err := b.runRNDC(context.Background(), "reconfig"); err != nil {
			t.Error(err)
		}
		if err := b.waitReconfigure(context.Background(), true); err != nil {
			t.Error(err)
		}
	})
	for _, path := range []string{cfg.MainConfig, options, zonePath} {
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.WriteFile(path, text, 0o600); err != nil {
				t.Error(err)
			}
		})
	}
	settings := func() *ConfigSettings {
		t.Helper()
		settings, err := b.ConfigSettings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return settings
	}
	draftFor := func(kind, name, view, directive string, configured bool, input ConfigSettingInput) *Draft {
		t.Helper()
		current := settings()
		scope := findSettingScope(t, current, kind, name, view)
		index := findSetting(t, current, scope, directive, configured)
		return prepareSettingDraft(t, current, scope, index, input)
	}
	validate := func(draft *Draft, want bool) DraftValidation {
		t.Helper()
		check, err := b.ValidateDraft(t.Context(), draft)
		if err != nil || check.Passed() != want {
			t.Fatalf("unexpected named-checkconf result: %+v, %v", check, err)
		}
		return check
	}
	activate := func(draft *Draft) {
		t.Helper()
		result, err := b.ActivateDraft(t.Context(), draft)
		if err != nil || result.Activation == nil || result.Activation.Outcome != "active" {
			t.Fatalf("configuration activation failed: %+v, %v", result.Activation, err)
		}
	}

	const secret = "aXNvbGF0ZWQtdGVzdC10c2lnLWtleQ=="
	keyPath := filepath.Join(cfg.WorkDir, "t33-tsig.conf")
	key := `key "t33-test." { algorithm hmac-sha256; secret "` + secret + `"; };` + "\n"
	writeFile(t, keyPath, key)
	invalidKey := filepath.Join(cfg.WorkDir, "t33-invalid-key.conf")
	const invalidSecret = "UNPARSEABLE-PROTECTED-TSIG"
	writeFile(t, invalidKey, strings.Replace(key, secret, invalidSecret, 1))
	invalid := draftFor(ConfigTSIGScope, "", "", "key", false, ConfigSettingInput{Value: invalidKey})
	diagnostics := validate(invalid, false)
	if len(diagnostics.Checks[0].Diagnostics) == 0 {
		t.Fatal("BIND emitted no positioned TSIG diagnostic")
	}
	for _, diag := range diagnostics.Checks[0].Diagnostics {
		if strings.Contains(diag.Message, invalidSecret) {
			t.Fatal("BIND diagnostic exposed a protected value")
		}
	}

	keyDraft := draftFor(ConfigTSIGScope, "", "", "key", false, ConfigSettingInput{Value: keyPath})
	if strings.Contains(keyDraft.Preview().Files[0].Text, secret) {
		t.Fatal("TSIG include preview exposed secret material")
	}
	validate(keyDraft, true)
	writeFile(t, keyPath, key+"// revised externally\n")
	if _, err := b.ActivateDraft(t.Context(), keyDraft); !errors.Is(err, ErrDraftConflict) {
		t.Fatal("activation did not guard the attached file revision")
	}
	writeFile(t, keyPath, key)
	activate(draftFor(ConfigTSIGScope, "", "", "key", false, ConfigSettingInput{Value: keyPath}))
	assertFileText(t, keyPath, key)

	const zone = "example.test"
	validate(draftFor(ConfigZoneScope, zone, "internal", "allow-update", false, ConfigSettingInput{Entries: `key "t33-test.";`}), true)
	validate(draftFor(ConfigZoneScope, zone, "internal", "update-policy", false, ConfigSettingInput{
		Value: "rules", Entries: "grant t33-test. zonesub A AAAA;",
	}), true)
	validate(draftFor(ConfigZoneScope, zone, "internal", "update-policy", false, ConfigSettingInput{
		Value: "rules", Entries: "grant t33-test. t33-invalid-rule-type example.test. A;",
	}), false)
	activate(draftFor(ConfigZoneScope, zone, "internal", "allow-transfer", true, ConfigSettingInput{
		Port: "15353", Transport: "tcp", Entries: `key "t33-test.";`,
	}))

	logFile := filepath.Join(cfg.WorkDir, "t33-query.log")
	activate(draftFor(ConfigLoggingScope, "", "", "channel", false, ConfigSettingInput{Name: "t33-log", Log: ConfigLogInput{
		Destination: "file", File: "t33-query.log", Rotation: "versions 2 size 1m", Severity: "info",
	}}))
	activate(draftFor(ConfigLoggingScope, "", "", "category", false, ConfigSettingInput{Name: "queries", Entries: "t33-log;"}))
	validate(draftFor(ConfigLoggingScope, "", "", "category", false, ConfigSettingInput{Name: "security", Entries: "t33-missing-channel;"}), false)
	logs, err := b.ConfiguredLogFiles(t.Context())
	if err != nil || len(logs) != 1 || logs[0].Path != logFile {
		t.Fatalf("authorized logging sources = %+v, %v", logs, err)
	}

	if !settings().Statistics {
		t.Fatal("BIND fixture lacks statistics HTTP support")
	}
	activate(draftFor(ConfigStatisticsScope, "", "", "inet", false, ConfigSettingInput{
		Value: "127.0.0.1", Port: "18083", Entries: "127.0.0.1;",
	}))
	listeners, err := b.StatisticsListeners(t.Context())
	if err != nil || len(listeners) != 1 || listeners[0].Address.String() != "127.0.0.1:18083" {
		t.Fatalf("configured statistics listeners = %+v, %v", listeners, err)
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+listeners[0].Address.String()+"/json/v1/server", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(response.Header.Get("Content-Type"), "application/json") {
		t.Fatal("BIND did not serve its statistics JSON on the configured listener")
	}

	tlsPath := filepath.Join(cfg.WorkDir, "t33-profile.conf")
	ca := writeServiceTestCertificate(t, cfg.WorkDir)
	writeFile(t, tlsPath, `tls "t33-tls" {
		cert-file "t33-cert.pem";
		key-file "t33-private.pem";
		protocols { TLSv1.2; TLSv1.3; };
	};
`)
	activate(draftFor(ConfigNewTLSScope, "", "", "tls", false, ConfigSettingInput{Value: tlsPath}))
	activate(draftFor(ConfigOptionsScope, "", "", "listen-on", false, ConfigSettingInput{
		Port: "18854", TLS: "t33-tls", Entries: "127.0.0.1;",
	}))
	draft := draftFor(ConfigTLSScope, "t33-tls", "", "protocols", true, ConfigSettingInput{Entries: "TLSv1.3;"})
	if diff := draft.Preview().Files[0].Text; strings.Contains(diff, "t33-private.pem") || strings.Contains(diff, "t33-cert.pem") {
		t.Fatal("TLS operand leaked into the preview")
	}
	activate(draft)
	resolver := &dns.Client{Net: "tcp-tls", Timeout: 2 * time.Second, TLSConfig: &tls.Config{
		RootCAs: ca, ServerName: "tls-fixture.test", MinVersion: tls.VersionTLS13,
	}}
	request := new(dns.Msg).SetQuestion("www.example.test.", dns.TypeA)
	reply, _, err := resolver.ExchangeContext(t.Context(), request, "127.0.0.1:18854")
	if err != nil || len(reply.Answer) != 1 || reply.Answer[0].(*dns.A).A.String() != "198.51.100.10" {
		t.Fatalf("configured DNS over TLS returned %v, %v", reply, err)
	}
}

func writeServiceTestCertificate(t *testing.T, directory string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tls-fixture.test"},
		DNSNames: []string{"tls-fixture.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rawCert, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rawCert})
	writeFile(t, filepath.Join(directory, "t33-cert.pem"), string(certPEM))
	writeFile(t, filepath.Join(directory, "t33-private.pem"), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey})))
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(certPEM) {
		t.Fatal("TLS fixture certificate could not be loaded")
	}
	return ca
}
