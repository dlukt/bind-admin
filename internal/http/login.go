package http

import (
	"crypto/rand"
	"errors"
	"net/http"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

const loginPurpose = "login"

func (h *handler) showLogin(w http.ResponseWriter, r *http.Request) {
	if requestIdentity(r).user.ID != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	h.renderLogin(w, r, http.StatusOK, h.takeNotice(w, r, "/login"))
}

func (h *handler) login(w http.ResponseWriter, r *http.Request) {
	if requestIdentity(r).user.ID != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !datastar.FormContentType(r) || r.ParseForm() != nil ||
		len(r.PostForm["email"]) != 1 || len(r.PostForm["password"]) != 1 ||
		r.PostForm.Get("email") == "" || r.PostForm.Get("password") == "" {
		h.audit(r, "", sessionObject, journal.SignIn, journal.InvalidInput)
		h.renderLogin(w, r, http.StatusUnprocessableEntity, "SignInFieldsRequired")
		return
	}
	result, err := h.accounts.Login(r.Context(), core.LoginCommand{
		Email: r.PostForm.Get("email"), Password: r.PostForm.Get("password"),
	})
	switch {
	case errors.Is(err, core.ErrInvalidCredentials), errors.Is(err, core.ErrEmailNotVerified):
		h.audit(r, "", sessionObject, journal.SignIn, journal.InvalidLogin)
		h.renderLogin(w, r, http.StatusUnauthorized, "SignInInvalid")
		return
	case err != nil:
		h.audit(r, "", sessionObject, journal.SignIn, journal.Failed)
		h.renderLogin(w, r, http.StatusServiceUnavailable, "AccountServiceUnavailable")
		return
	}

	if !result.User.IsVerified {
		if err := h.accounts.Logout(r.Context(), result.Token); err != nil && !errors.Is(err, core.ErrSessionNotFound) {
			h.audit(r, "", sessionObject, journal.SignIn, journal.Failed)
			h.renderLogin(w, r, http.StatusServiceUnavailable, "AccountServiceUnavailable")
			return
		}
		h.audit(r, "", sessionObject, journal.SignIn, journal.InvalidLogin)
		h.renderLogin(w, r, http.StatusUnauthorized, "SignInInvalid")
		return
	}

	h.setAccountCookie(w, sessionCookie, result.Token, 0, result.Session.ExpiresAt)
	h.setAccountCookie(w, loginCookie, "", -1, time.Time{})
	h.audit(r, result.User.ID, sessionObject, journal.SignIn, journal.Succeeded)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *handler) logout(w http.ResponseWriter, r *http.Request) {
	identity := requestIdentity(r)
	err := h.accounts.Logout(r.Context(), identity.session)
	if err != nil && !errors.Is(err, core.ErrSessionNotFound) {
		h.audit(r, identity.user.ID, sessionObject, journal.SignOut, journal.Failed)
		h.requestError(w, r, http.StatusServiceUnavailable, "AccountServiceUnavailable")
		return
	}

	h.setAccountCookie(w, sessionCookie, "", -1, time.Time{})
	h.audit(r, identity.user.ID, sessionObject, journal.SignOut, journal.Succeeded)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *handler) renderLogin(w http.ResponseWriter, r *http.Request, status int, message string) {
	locale := h.requestLocale(r)
	document := layouts.Document{
		Title: locale.Text("SignIn") + " · BIND Admin", Canonical: h.canonical("/login"),
		Language: locale.Language, Theme: requestTheme(r),
	}
	csrf := h.preSignInCSRF(w, r, loginPurpose)
	if err := renderDocument(w, r, locale, status, pages.SignIn(document, locale, csrf, message, status >= http.StatusBadRequest)); err != nil {
		h.audit(r, "", sessionObject, journal.SignIn, journal.Failed)
	}
}

func (h *handler) preSignInCSRF(w http.ResponseWriter, r *http.Request, purpose string) string {
	challenge := cookieValue(r, h.cookieName(loginCookie))
	if challenge == "" || len(challenge) > core.MaxTokenLength {
		challenge = rand.Text()
		h.setAccountCookie(w, loginCookie, challenge, loginCookieAge, time.Time{})
	}
	return h.csrfToken(purpose, challenge)
}
