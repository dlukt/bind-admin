package http

import (
	"errors"
	"net/http"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/accounts"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

const (
	invitationPath    = "/invitation"
	invitationPurpose = "invitation"
)

var accountObject = access.Object{Kind: access.Account}

func (h *handler) registerAdministration(mux *http.ServeMux) {
	admin := func(action journal.Action, serve http.HandlerFunc) http.HandlerFunc {
		return h.authorize(endpoint{rule: sectionAccess[layouts.AdministrationPath], action: action, maxBody: 8192}, serve)
	}
	mux.HandleFunc("POST /administration/users", admin(journal.CreateAccount, h.provisionUser(false)))
	mux.HandleFunc("POST /administration/invitations", admin(journal.InviteAccount, h.provisionUser(true)))
	mux.HandleFunc("POST /administration/users/{id}/invitation", admin(journal.RenewInvitation, h.renewInvitation))
	mux.HandleFunc("POST /administration/users/{id}/role", admin(journal.UpdateRole, h.updateUserRole))
	mux.HandleFunc("POST /administration/users/{id}/sessions/revoke", admin(journal.RevokeSessions, h.revokeUserSessions))

	public := endpoint{
		rule: access.Rule{Object: accountObject}, action: journal.AcceptInvitation,
		anonymousCSRF: invitationPurpose, maxBody: 8192,
	}
	mux.HandleFunc("GET "+invitationPath, h.authorize(public, h.showInvitation))
	mux.HandleFunc("POST "+invitationPath, h.authorize(public, h.acceptInvitation))
}

func (h *handler) renderAdministration(w http.ResponseWriter, r *http.Request, page layouts.ApplicationPage, status int, form pages.UserForm) {
	actor := requestIdentity(r).user.ID
	users, err := h.accounts.ListUsers(r.Context(), actor)
	switch {
	case errors.Is(err, accounts.ErrAdministratorRequired):
		h.audit(r, actor, sectionAccess[layouts.AdministrationPath].Object, journal.ViewPage, journal.Forbidden)
		h.requestError(w, r, http.StatusForbidden, "AccessDenied")
	case err != nil:
		h.audit(r, actor, sectionAccess[layouts.AdministrationPath].Object, journal.ViewPage, journal.Failed)
		h.requestError(w, r, http.StatusServiceUnavailable, "AccountServiceUnavailable")
	default:
		if err := renderDocument(w, r, page.Locale, status, pages.Administration(page, users, actor, form)); err != nil {
			h.audit(r, actor, sectionAccess[layouts.AdministrationPath].Object, journal.ViewPage, journal.Failed)
		}
	}
}

func (h *handler) provisionUser(invite bool) http.HandlerFunc {
	action, message := journal.CreateAccount, "AccountFieldsInvalid"
	fields := []string{"email", "username", "role", "password"}
	if invite {
		action, message = journal.InviteAccount, "InvitationFieldsInvalid"
		fields = fields[:3]
	}
	return func(w http.ResponseWriter, r *http.Request) {
		valid := hasAccountFields(r, fields...)
		form := pages.UserForm{
			Email: r.PostForm.Get("email"), Username: r.PostForm.Get("username"),
			Role: core.Role(r.PostForm.Get("role")), Invitation: invite,
		}
		if !valid {
			h.administrationError(w, r, action, "", core.ErrInvalidInput, message, form)
			return
		}
		actor := requestIdentity(r).user.ID
		cmd := accounts.NewUser{
			Email: form.Email, Username: form.Username, Role: form.Role, Password: r.PostForm.Get("password"),
		}
		if invite {
			result, err := h.accounts.InviteUser(r.Context(), actor, cmd)
			if err != nil {
				h.administrationError(w, r, action, result.User.ID, err, message, form)
				return
			}
			h.audit(r, actor, accountTarget(result.User.ID), action, journal.Succeeded)
			h.showInvitationCode(w, r, result)
			return
		}
		user, err := h.accounts.CreateUser(r.Context(), actor, cmd)
		if err != nil {
			h.administrationError(w, r, action, user.ID, err, message, form)
			return
		}
		h.audit(r, actor, accountTarget(user.ID), action, journal.Succeeded)
		h.adminRedirect(w, r, "account-created", layouts.AdministrationPath)
	}
}

func (h *handler) renewInvitation(w http.ResponseWriter, r *http.Request) {
	actor := requestIdentity(r).user.ID
	result, err := h.accounts.RenewInvitation(r.Context(), actor, core.ID(r.PathValue("id")))
	if err != nil {
		h.administrationError(w, r, journal.RenewInvitation, result.User.ID, err, "InvitationFieldsInvalid", pages.UserForm{})
		return
	}
	h.audit(r, actor, accountTarget(result.User.ID), journal.RenewInvitation, journal.Succeeded)
	h.showInvitationCode(w, r, result)
}

func (h *handler) updateUserRole(w http.ResponseWriter, r *http.Request) {
	if !hasAccountFields(r, "role") {
		h.administrationError(w, r, journal.UpdateRole, "", core.ErrInvalidInput, "RoleInvalid", pages.UserForm{})
		return
	}
	actor := requestIdentity(r).user.ID
	role := core.Role(r.PostForm.Get("role"))
	user, err := h.accounts.UpdateUserRole(r.Context(), actor, core.ID(r.PathValue("id")), role)
	if err != nil {
		h.administrationError(w, r, journal.UpdateRole, user.ID, err, "RoleInvalid", pages.UserForm{})
		return
	}
	h.audit(r, actor, accountTarget(user.ID), journal.UpdateRole, journal.Succeeded)
	destination := layouts.AdministrationPath
	if user.ID == actor && role != core.RoleAdmin {
		destination = "/"
	}
	h.adminRedirect(w, r, "role-saved", destination)
}

func (h *handler) revokeUserSessions(w http.ResponseWriter, r *http.Request) {
	actor := requestIdentity(r).user.ID
	user, err := h.accounts.RevokeUserSessions(r.Context(), actor, core.ID(r.PathValue("id")))
	if err != nil {
		h.administrationError(w, r, journal.RevokeSessions, user.ID, err, "RequestRejected", pages.UserForm{})
		return
	}
	h.audit(r, actor, accountTarget(user.ID), journal.RevokeSessions, journal.Succeeded)
	destination := layouts.AdministrationPath
	if user.ID == actor {
		h.setAccountCookie(w, sessionCookie, "", -1, time.Time{})
		destination = "/login"
	}
	h.adminRedirect(w, r, "sessions-revoked", destination)
}

func (h *handler) showInvitation(w http.ResponseWriter, r *http.Request) {
	if requestIdentity(r).user.ID != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	h.renderInvitation(w, r, http.StatusOK, "")
}

func (h *handler) acceptInvitation(w http.ResponseWriter, r *http.Request) {
	if requestIdentity(r).user.ID != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !hasAccountFields(r, "code", "password", "confirmation") {
		h.audit(r, "", accountObject, journal.AcceptInvitation, journal.InvalidInput)
		h.renderInvitation(w, r, http.StatusUnprocessableEntity, "InvitationAcceptanceFields")
		return
	}
	if r.PostForm.Get("password") != r.PostForm.Get("confirmation") {
		h.audit(r, "", accountObject, journal.AcceptInvitation, journal.InvalidInput)
		h.renderInvitation(w, r, http.StatusUnprocessableEntity, "PasswordsDoNotMatch")
		return
	}
	user, err := h.accounts.AcceptInvitation(r.Context(), r.PostForm.Get("code"), r.PostForm.Get("password"))
	switch {
	case errors.Is(err, core.ErrTokenNotFound), errors.Is(err, core.ErrTokenExpired), errors.Is(err, core.ErrTokenConsumed),
		errors.Is(err, core.ErrUserNotFound), errors.Is(err, accounts.ErrAccountAlreadyActive):
		h.audit(r, "", accountObject, journal.AcceptInvitation, journal.InvalidInput)
		h.renderInvitation(w, r, http.StatusUnprocessableEntity, "InvitationInvalid")
	case errors.Is(err, core.ErrInvalidInput):
		h.audit(r, "", accountObject, journal.AcceptInvitation, journal.InvalidInput)
		h.renderInvitation(w, r, http.StatusUnprocessableEntity, "PasswordInvalid")
	case err != nil:
		h.audit(r, "", accountObject, journal.AcceptInvitation, journal.Failed)
		h.renderInvitation(w, r, http.StatusServiceUnavailable, "AccountServiceUnavailable")
	default:
		h.audit(r, user.ID, accountTarget(user.ID), journal.AcceptInvitation, journal.Succeeded)
		h.setAccountCookie(w, loginCookie, "", -1, time.Time{})
		h.adminRedirect(w, r, "invitation-accepted", "/login")
	}
}

func (h *handler) showInvitationCode(w http.ResponseWriter, r *http.Request, result accounts.Invitation) {
	page := h.applicationPage(r, layouts.AdministrationSection(), http.StatusOK, "")
	_ = renderDocument(w, r, page.Locale, http.StatusOK, pages.InvitationCode(page, result, h.canonical(invitationPath)))
}

func (h *handler) renderInvitation(w http.ResponseWriter, r *http.Request, status int, message string) {
	locale := h.requestLocale(r)
	document := layouts.Document{
		Title: locale.Text("AcceptInvitation") + " · BIND Admin", Canonical: h.canonical(invitationPath),
		Language: locale.Language, Theme: requestTheme(r),
	}
	csrf := h.preSignInCSRF(w, r, invitationPurpose)
	_ = renderDocument(w, r, locale, status, pages.AcceptInvitation(document, locale, csrf, message))
}

func (h *handler) administrationError(w http.ResponseWriter, r *http.Request, action journal.Action, target core.ID, err error, invalidMessage string, form pages.UserForm) {
	status, message, result := http.StatusUnprocessableEntity, invalidMessage, journal.InvalidInput
	switch {
	case errors.Is(err, accounts.ErrAdministratorRequired):
		status, message, result = http.StatusForbidden, "AccessDenied", journal.Forbidden
	case errors.Is(err, core.ErrUserNotFound):
		status, message = http.StatusNotFound, "AccountMissing"
	case errors.Is(err, core.ErrEmailExists):
		status, message = http.StatusConflict, "AccountEmailExists"
	case errors.Is(err, core.ErrUsernameExists):
		status, message = http.StatusConflict, "AccountUsernameExists"
	case errors.Is(err, accounts.ErrLastAdministrator):
		status, message = http.StatusConflict, "LastAdministrator"
	case errors.Is(err, accounts.ErrAccountAlreadyActive):
		status, message = http.StatusConflict, "AccountAlreadyActive"
	case !errors.Is(err, core.ErrInvalidInput):
		status, message, result = http.StatusServiceUnavailable, "AccountServiceUnavailable", journal.Failed
	}
	h.audit(r, requestIdentity(r).user.ID, accountTarget(target), action, result)
	if status == http.StatusForbidden || status == http.StatusServiceUnavailable {
		h.requestError(w, r, status, message)
		return
	}
	page := h.applicationPage(r, layouts.AdministrationSection(), status, message)
	h.renderAdministration(w, r, page, status, form)
}

func accountTarget(id core.ID) access.Object {
	return access.Object{Kind: access.Account, ID: string(id)}
}

func hasAccountFields(r *http.Request, fields ...string) bool {
	if !datastar.FormContentType(r) || r.ParseForm() != nil {
		return false
	}
	for _, field := range fields {
		if len(r.PostForm[field]) != 1 || r.PostForm.Get(field) == "" {
			return false
		}
	}
	return true
}

func (h *handler) adminRedirect(w http.ResponseWriter, r *http.Request, notice, path string) {
	h.setNotice(w, r, notice, path)
	http.Redirect(w, r, path, http.StatusSeeOther)
}
