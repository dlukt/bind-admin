package http

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/a-h/templ"
	"github.com/dlukt/bind-admin/assets"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/localize"
)

const healthBody = "ok\n"

type handler struct {
	base        *url.URL
	proxy       netip.Addr
	catalog     *localize.Catalog
	accounts    AccountStore
	bind        *bind.Instance
	grants      access.Grants
	record      journal.Record
	readJournal journal.Search
	originCheck http.CrossOriginProtection
	csrfKey     [32]byte
	drafts      pendingZoneDrafts
}

// NewHandler builds the HTTP handler using the installation's accounts and journal.
func NewHandler(cfg Config, accounts AccountStore, record journal.Record, readJournal journal.Search) (http.Handler, error) {
	h, err := newHandler(cfg, accounts, record)
	if err != nil {
		return nil, err
	}
	h.readJournal = readJournal

	mux := http.NewServeMux()
	h.registerApplication(mux)
	mux.HandleFunc("GET /healthz", h.healthz)
	mux.Handle("GET /assets/", staticHandler(assets.Files))
	return withSecurityHeaders(h.checkTransport(mux)), nil
}

func newHandler(cfg Config, accounts AccountStore, record journal.Record) (*handler, error) {
	base, err := cfg.origin()
	if err != nil {
		return nil, err
	}
	if accounts == nil || record == nil {
		return nil, errors.New("HTTP requires an account store and journal recorder")
	}
	catalog, err := localize.New()
	if err != nil {
		return nil, err
	}
	h := &handler{
		base: base, proxy: cfg.TrustedProxy.Unmap(), catalog: catalog,
		accounts: accounts, record: record, grants: cfg.ReadGrants, bind: cfg.BIND,
	}
	if _, err := rand.Read(h.csrfKey[:]); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *handler) canonical(path string) string {
	u := *h.base
	u.Path = path
	return u.String()
}

func (h *handler) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, healthBody)
}

func staticHandler(files fs.FS) http.Handler {
	served := http.StripPrefix("/assets/", http.FileServer(http.FS(files)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/assets/")
		if _, err := fs.Stat(files, name); err != nil {
			http.NotFound(w, r)
			return
		}
		switch {
		case strings.HasSuffix(name, ".css"):
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		case strings.HasSuffix(name, ".js"):
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		}
		w.Header().Set("Cache-Control", "public, max-age=300")
		served.ServeHTTP(w, r)
	})
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce, err := newNonce()
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", contentSecurityPolicy(nonce))
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		ctx := templ.WithNonce(r.Context(), nonce)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func newNonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// contentSecurityPolicy allows the pinned Datastar bundle to compile
// expressions with the document nonce. It does not allow unsafe-eval
// or unsafe-inline. A full document passes the nonce via data-nonce.
func contentSecurityPolicy(nonce string) string {
	return "default-src 'none'; script-src 'self' 'nonce-" + nonce + "'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}
