package http

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/accounts"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
)

const (
	sessionCookie  = "bind_admin_session"
	loginCookie    = "bind_admin_login"
	csrfField      = "csrf"
	csrfHeader     = "X-CSRF-Token"
	loginCookieAge = 15 * 60
)

type AccountStore interface {
	Login(context.Context, core.LoginCommand) (core.AuthResult, error)
	AuthenticateSession(context.Context, string) (core.UserPublic, core.SessionPublic, error)
	Logout(context.Context, string) error
	ListUsers(context.Context, core.ID) ([]accounts.ManagedUser, error)
	CreateUser(context.Context, core.ID, accounts.NewUser) (core.UserPublic, error)
	InviteUser(context.Context, core.ID, accounts.NewUser) (accounts.Invitation, error)
	RenewInvitation(context.Context, core.ID, core.ID) (accounts.Invitation, error)
	AcceptInvitation(context.Context, string, string) (core.UserPublic, error)
	UpdateUserRole(context.Context, core.ID, core.ID, core.Role) (core.UserPublic, error)
	RevokeUserSessions(context.Context, core.ID, core.ID) (core.UserPublic, error)
}

type identity struct {
	user    core.UserPublic
	session string
}

type identityKey struct{}

func requestIdentity(r *http.Request) identity {
	value, _ := r.Context().Value(identityKey{}).(identity)
	return value
}

type endpoint struct {
	rule          access.Rule
	action        journal.Action
	anonymousCSRF string
	maxBody       int64
}

// authorize is used by application routes, including Datastar and operations.
// It checks the current account and grant before invoking the route handler.
func (h *handler) authorize(route endpoint, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Vary", "Cookie, Datastar-Request")
		identity, err := h.authenticate(w, r)
		if err != nil {
			h.audit(r, "", route.rule.Object, route.action, journal.Failed)
			h.requestError(w, r, http.StatusServiceUnavailable, "AccountServiceUnavailable")
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), identityKey{}, identity))

		allowAnonymous := route.anonymousCSRF != ""
		safe := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
		if !allowAnonymous && identity.user.ID == "" {
			h.audit(r, "", route.rule.Object, route.action, journal.Unauthenticated)
			if safe && !datastar.IsRequest(r) {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			h.requestError(w, r, http.StatusUnauthorized, "SignInRequired")
			return
		}
		if !allowAnonymous && !h.grants.Allows(identity.user, route.rule) {
			h.audit(r, identity.user.ID, route.rule.Object, route.action, journal.Forbidden)
			h.requestError(w, r, http.StatusForbidden, "AccessDenied")
			return
		}
		if !safe {
			if route.maxBody > 0 {
				r.Body = http.MaxBytesReader(w, r.Body, route.maxBody)
			}
			purpose, secret := "session", identity.session
			if allowAnonymous {
				purpose, secret = route.anonymousCSRF, cookieValue(r, h.cookieName(loginCookie))
			}
			if !h.validCSRF(r, purpose, secret) {
				h.audit(r, identity.user.ID, route.rule.Object, route.action, journal.InvalidCSRF)
				h.requestError(w, r, http.StatusForbidden, "RequestRejected")
				return
			}
		}

		next(w, r)
	}
}

func (h *handler) authenticate(w http.ResponseWriter, r *http.Request) (identity, error) {
	token := cookieValue(r, h.cookieName(sessionCookie))
	if token == "" {
		return identity{}, nil
	}
	user, _, err := h.accounts.AuthenticateSession(r.Context(), token)
	if errors.Is(err, core.ErrSessionNotFound) || errors.Is(err, core.ErrUserNotFound) || (err == nil && !user.IsVerified) {
		h.setAccountCookie(w, sessionCookie, "", -1, time.Time{})
		return identity{}, nil
	}
	if err != nil {
		return identity{}, err
	}
	return identity{user: user, session: token}, nil
}

func (h *handler) validCSRF(r *http.Request, purpose, secret string) bool {
	if secret == "" || len(secret) > core.MaxTokenLength || h.originCheck.Check(r) != nil {
		return false
	}
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		if len(origins) != 1 || origins[0] != h.base.String() {
			return false
		}
	}
	values := r.Header.Values(csrfHeader)
	if len(values) == 0 {
		if !datastar.FormContentType(r) || r.ParseForm() != nil {
			return false
		}
		values = r.PostForm[csrfField]
	}
	return len(values) == 1 && hmac.Equal([]byte(values[0]), []byte(h.csrfToken(purpose, secret)))
}

// csrfToken binds the submitted value to the current session or to the
// short-lived login cookie. Neither cookie's value is rendered in the document.
func (h *handler) csrfToken(purpose, secret string) string {
	mac := hmac.New(sha256.New, h.csrfKey[:])
	_, _ = io.WriteString(mac, purpose+"\x00")
	_, _ = io.WriteString(mac, secret)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (h *handler) cookieName(name string) string {
	if h.base.Scheme == "https" {
		return "__Host-" + name
	}
	return name
}

func (h *handler) setAccountCookie(w http.ResponseWriter, name, value string, maxAge int, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: h.cookieName(name), Value: value, Path: "/", MaxAge: maxAge, Expires: expires,
		HttpOnly: true, Secure: h.base.Scheme == "https", SameSite: http.SameSiteLaxMode,
	})
}

func (h *handler) audit(r *http.Request, actor core.ID, target access.Object, action journal.Action, result journal.Result) {
	h.record(r.Context(), journal.Event{Actor: actor, Time: time.Now().UTC(), Target: target, Action: action, Result: result})
}

func (h *handler) checkTransport(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.acceptTransport(r) {
			h.audit(r, "", access.Object{Kind: access.HTTP}, journal.CheckTransport, journal.Forbidden)
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "request rejected", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *handler) acceptTransport(r *http.Request) bool {
	if strings.ContainsAny(r.Host, "/?#@") {
		return false
	}
	origin, err := parseBaseURL(h.base.Scheme + "://" + r.Host)
	if err != nil {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	if !h.proxy.IsValid() {
		return peer.Unmap().IsLoopback() && isLoopbackHost(origin.Hostname())
	}

	protocol := r.Header.Values("X-Forwarded-Proto")
	return peer.Unmap() == h.proxy && origin.Host == h.base.Host &&
		len(protocol) == 1 && protocol[0] == "https"
}
