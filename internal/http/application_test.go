package http

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSectionLanguageNegotiation(t *testing.T) {
	h := mustHandler(t, "http://127.0.0.1:8080")
	for _, tc := range []struct {
		name, accept, saved, language, title, breadcrumb string
	}{
		{"default", "", "", "en", "Zones", "Breadcrumb"},
		{"unsupported", "fr-CA, ja;q=0.8", "", "en", "Zones", "Breadcrumb"},
		{"weighted", "en;q=0.2, de-CH;q=0.9", "", "de", "Zonen", "Navigationspfad"},
		{"excluded", "de;q=0, fr", "", "en", "Zones", "Breadcrumb"},
		{"saved overrides header", "en-GB", "de", "de", "Zonen", "Navigationspfad"},
		{"saved English", "de-DE", "en", "en", "Zones", "Breadcrumb"},
		{"unsupported saved choice", "de-AT", "es", "de", "Zonen", "Navigationspfad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/zones", nil)
			req.Header.Set("Accept-Language", tc.accept)
			if tc.saved != "" {
				req.AddCookie(&http.Cookie{Name: languageCookie, Value: tc.saved})
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			body := rec.Body.String()
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != tc.language ||
				!strings.Contains(body, `<html lang="`+tc.language+`"`) ||
				!strings.Contains(body, `<h1>`+tc.title+`</h1>`) ||
				!strings.Contains(body, `aria-label="`+tc.breadcrumb+`"`) ||
				!strings.Contains(body, `href="http://127.0.0.1:8080/zones"`) {
				t.Fatalf("status=%d Content-Language=%q, want %s and a localized %s document", rec.Code, rec.Header().Get("Content-Language"), tc.language, tc.title)
			}
			if got := rec.Header().Get("Vary"); got != "Accept-Language, Cookie" {
				t.Errorf("Vary = %q", got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "private, no-store" {
				t.Errorf("Cache-Control = %q", got)
			}
			assertDocumentNonce(t, rec)
		})
	}
}

func TestSavePreferences(t *testing.T) {
	h := mustHandler(t, "https://example.com")
	form := url.Values{"returnTo": {"/zones"}, "language": {"de"}}
	post := preferenceRequest(form)
	post.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, post)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/zones" {
		t.Fatalf("save status=%d redirect=%q", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 2 || cookies[0].Name != languageCookie || cookies[0].Value != "de" ||
		cookies[0].MaxAge != preferenceAge || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("save cookies = %v", cookies)
	}

	req := httptest.NewRequest(http.MethodGet, "/zones", nil)
	req.Header.Set("Accept-Language", "en-GB")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Content-Language") != "de" || !strings.Contains(rec.Body.String(), `role="status">Sprache gespeichert.`) {
		t.Fatal("redirect target missed the selected language or success message")
	}
	expired := rec.Result().Cookies()
	if len(expired) != 1 || expired[0].Name != noticeCookie || expired[0].MaxAge != -1 {
		t.Fatalf("consumed notice cookies = %v", expired)
	}
}

func TestRejectInvalidPreferences(t *testing.T) {
	h := mustHandler(t, "http://127.0.0.1:8080")
	for _, tc := range []struct {
		name  string
		form  url.Values
		site  string
		code  int
		alert string
	}{
		{
			name: "unsupported theme", form: url.Values{"returnTo": {"/zones"}, "theme": {"purple"}},
			code: http.StatusUnprocessableEntity, alert: "Wählen Sie eine unterstützte Sprache",
		},
		{
			name: "ambiguous update", form: url.Values{"returnTo": {"/"}, "language": {"en"}, "theme": {"dark"}},
			code: http.StatusUnprocessableEntity, alert: "Wählen Sie eine unterstützte Sprache",
		},
		{
			name: "unknown return path", form: url.Values{"returnTo": {"//example.com/zones"}, "theme": {"dark"}},
			code: http.StatusUnprocessableEntity, alert: "Wählen Sie eine unterstützte Sprache",
		},
		{
			name: "cross origin", form: url.Values{"returnTo": {"/"}, "theme": {"dark"}}, site: "cross-site",
			code: http.StatusForbidden, alert: "Die Anfrage zum Speichern der Einstellung wurde abgelehnt.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := preferenceRequest(tc.form)
			req.Header.Set("Accept-Language", "de")
			if tc.site != "" {
				req.Header.Set("Sec-Fetch-Site", tc.site)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.code || !strings.Contains(rec.Body.String(), `role="alert">`+tc.alert) {
				t.Fatalf("status=%d, want %d with German validation feedback", rec.Code, tc.code)
			}
			if rec.Header().Get("Set-Cookie") != "" || rec.Header().Get("Location") != "" {
				t.Fatalf("invalid update published a cookie or redirect: %v", rec.Header())
			}
		})
	}
}

func preferenceRequest(form url.Values) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/preferences", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}
