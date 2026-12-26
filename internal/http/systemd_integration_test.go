//go:build systemdintegration

package http

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/appconfig"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

const systemdTestUnit = "bind-admin-test.service"

func TestSystemdWithoutDelegation(t *testing.T) {
	h, instance, events := systemdTestHandler(t)
	page := bindTestGET(h, layouts.OperationsPath, adminToken, false)
	assertBindResponse(t, page, http.StatusOK,
		[]string{systemdTestUnit, "inactive (dead)", "Grant the exact command"}, []string{layouts.ServiceControlPath})

	report := instance.Probe(t.Context()).Systemd
	if report.ActiveState != "inactive" || len(report.Actions) != 3 {
		t.Fatalf("setup systemd status = %+v", report)
	}
	for _, check := range report.Actions {
		if check.Available || check.Problem != bind.SystemdDelegationMissing {
			t.Errorf("setup enabled %s without delegation: %+v", check.Action, check)
		}
	}

	post := formRequest(layouts.ServiceControlPath+"start", url.Values{csrfField: {documentCSRF(t, page)}})
	post.Header.Set("Accept-Language", "de")
	addFixtureSession(post, adminToken)
	assertBindResponse(t, send(h, post), http.StatusServiceUnavailable,
		[]string{"Geben Sie den exakten Befehl", "inactive (dead)"}, []string{layouts.ServiceControlPath, "sudo:"})
	assertSystemdEvent(t, *events, journal.StartService, journal.Failed, "admin-id")
	if pid := systemdMainPID(t); pid != 0 {
		t.Fatalf("unit started without delegation: MainPID=%d", pid)
	}
}

func TestSystemdWithPartialDelegation(t *testing.T) {
	h, _, _ := systemdTestHandler(t)
	page := bindTestGET(h, layouts.OperationsPath, adminToken, false)
	assertBindResponse(t, page, http.StatusOK,
		[]string{layouts.ServiceControlPath + "start", "inactive (dead)", "Grant the exact command"},
		[]string{layouts.ServiceControlPath + "stop", layouts.ServiceControlPath + "restart"})
	if pid := systemdMainPID(t); pid != 0 {
		t.Fatalf("permission probe started the unit: MainPID=%d", pid)
	}
}

func TestSystemdWithDelegation(t *testing.T) {
	h, _, events := systemdTestHandler(t)
	page := bindTestGET(h, layouts.OperationsPath, adminToken, false)
	csrf := documentCSRF(t, page)
	forms := []string{layouts.ServiceControlPath + "start", layouts.ServiceControlPath + "stop", layouts.ServiceControlPath + "restart"}
	assertBindResponse(t, page, http.StatusOK, forms, nil)
	assertBindResponse(t, bindTestGET(h, layouts.OperationsPath, adminToken, true), http.StatusOK,
		append([]string{"selector #bind-service-status", "inactive (dead)"}, forms...), []string{"<!doctype"})
	assertBindResponse(t, bindTestGET(h, layouts.OperationsPath, readerToken, false), http.StatusOK,
		[]string{systemdTestUnit, "inactive (dead)"}, forms)

	for _, test := range []struct {
		name   string
		modify func(*http.Request)
		form   url.Values
		status int
		result journal.Result
		actor  string
	}{
		{"anonymous", func(*http.Request) {}, url.Values{csrfField: {csrf}}, http.StatusUnauthorized, journal.Unauthenticated, ""},
		{"reader", func(r *http.Request) { addFixtureSession(r, readerToken) }, url.Values{csrfField: {csrf}}, http.StatusForbidden, journal.Forbidden, "reader-id"},
		{"missing CSRF", func(r *http.Request) { addFixtureSession(r, adminToken) }, nil, http.StatusForbidden, journal.InvalidCSRF, "admin-id"},
		{"different unit", func(r *http.Request) { addFixtureSession(r, adminToken) }, url.Values{csrfField: {csrf}, "unit": {"bind-admin-other.service"}}, http.StatusUnprocessableEntity, journal.InvalidInput, "admin-id"},
		{"cross-site Datastar", func(r *http.Request) {
			addFixtureSession(r, adminToken)
			r.Header.Set(datastar.RequestHeader, "true")
			r.Header.Set("Origin", "https://example.test")
		}, url.Values{csrfField: {csrf}}, http.StatusForbidden, journal.InvalidCSRF, "admin-id"},
	} {
		t.Run(test.name, func(t *testing.T) {
			post := formRequest(layouts.ServiceControlPath+"start", test.form)
			test.modify(post)
			assertBindResponse(t, send(h, post), test.status, nil, []string{"bind-admin-other.service"})
			assertSystemdEvent(t, *events, journal.StartService, test.result, test.actor)
		})
	}
	assertBindResponse(t, bindTestGET(h, layouts.ServiceControlPath+"start", adminToken, false), http.StatusMethodNotAllowed, nil, nil)
	unknown := formRequest(layouts.ServiceControlPath+"reload", url.Values{csrfField: {csrf}})
	addFixtureSession(unknown, adminToken)
	assertBindResponse(t, send(h, unknown), http.StatusNotFound, nil, nil)
	if pid := systemdMainPID(t); pid != 0 {
		t.Fatalf("a rejected request changed the unit: MainPID=%d", pid)
	}

	var previousPID int
	for _, step := range []struct {
		command string
		audit   journal.Action
		state   string
	}{
		{"start", journal.StartService, "active (running)"},
		{"restart", journal.RestartService, "active (running)"},
		{"stop", journal.StopService, "inactive (dead)"},
	} {
		t.Run(step.command, func(t *testing.T) {
			post := formRequest(layouts.ServiceControlPath+step.command, url.Values{csrfField: {csrf}})
			addFixtureSession(post, adminToken)
			result := send(h, post)
			if result.Code != http.StatusSeeOther || result.Header().Get("Location") != layouts.OperationsPath {
				t.Fatalf("operation returned %d with location %q", result.Code, result.Header().Get("Location"))
			}
			assertSystemdEvent(t, *events, step.audit, journal.Succeeded, "admin-id")
			pid := systemdMainPID(t)
			if (step.command == "stop" && pid != 0) || (step.command != "stop" && (pid == 0 || pid == previousPID)) {
				t.Errorf("%s left MainPID=%d, previous MainPID=%d", step.command, pid, previousPID)
			}
			previousPID = pid

			get := fixtureRequest(http.MethodGet, layouts.OperationsPath, nil)
			addFixtureSession(get, adminToken)
			get.AddCookie(findCookie(t, result, noticeCookie))
			assertBindResponse(t, send(h, get), http.StatusOK,
				[]string{"systemd completed the " + step.command + " job.", step.state, systemdTestUnit}, nil)
		})
	}

	assertBindResponse(t, bindTestGET(h, layouts.JournalPath+"?action=service.restart&target="+systemdTestUnit, adminToken, false), http.StatusOK,
		[]string{systemdTestUnit, "Restart service", "Succeeded"}, []string{"No matching entries."})
	assertBindResponse(t, bindTestGET(h, layouts.JournalPath+"?action=service.restart&target="+systemdTestUnit, readerToken, false), http.StatusOK,
		[]string{"No matching entries."}, nil)
}

func systemdTestHandler(t *testing.T) (http.Handler, *bind.Instance, *[]journal.Event) {
	t.Helper()
	if os.Getenv("BIND_ADMIN_SYSTEMD_TEST") != "1" || os.Geteuid() == 0 {
		t.Skip("run make test-systemd in the isolated systemd container")
	}
	cfg, err := bind.ConfigFromEnv(func(key string) string {
		if key == "BIND_UNIT" {
			return systemdTestUnit
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	instance := openBindTestInstance(t, cfg)
	history, err := journal.Open(t.Context(), appconfig.DatabaseConfig{StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = history.Close() })
	persist := history.Recorder(slog.New(slog.DiscardHandler))
	var events []journal.Event
	h, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", BIND: instance}, sampleSessions,
		func(ctx context.Context, event journal.Event) {
			events = append(events, event)
			persist(ctx, event)
		}, history.Search)
	if err != nil {
		t.Fatal(err)
	}
	return h, instance, &events
}

func assertSystemdEvent(t *testing.T, events []journal.Event, action journal.Action, result journal.Result, actor string) {
	t.Helper()
	if len(events) == 0 {
		t.Fatal("no operation event recorded")
	}
	event := events[len(events)-1]
	target := access.Object{Kind: access.Operations, ID: systemdTestUnit}
	if event.Action != action || event.Result != result || string(event.Actor) != actor || event.Time.IsZero() || event.Target != target {
		t.Errorf("operation event = %+v, want %s %s by %q on %+v", event, action, result, actor, target)
	}
}

func systemdMainPID(t *testing.T) int {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "/usr/bin/systemctl", "show", "-p", "MainPID", "--value", "--", systemdTestUnit).Output()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	return pid
}
