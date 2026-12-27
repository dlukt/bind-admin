// Package journal records structured application events for the service journal.
package journal

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
)

type Action string

const (
	SignIn                     Action = "session.login"
	SignOut                    Action = "session.logout"
	CreateAccount              Action = "account.create"
	InviteAccount              Action = "account.invite"
	RenewInvitation            Action = "account.invitation.renew"
	AcceptInvitation           Action = "account.invitation.accept"
	UpdateRole                 Action = "account.role.update"
	RevokeSessions             Action = "session.revoke"
	UpdatePreference           Action = "preferences.update"
	ViewPage                   Action = "page.view"
	PreviewConfigurationDraft  Action = "configuration.draft.preview"
	ActivateConfigurationDraft Action = "configuration.draft.activate"
	PreviewDraft               Action = "zones.draft.preview"
	ActivateDraft              Action = "zones.draft.activate"
	ExportZone                 Action = "zones.export"
	ExportDS                   Action = "zones.dnssec.export"
	DNSSECRollover             Action = "zones.dnssec.rollover"
	DNSSECDSPublished          Action = "zones.dnssec.ds-published"
	DNSSECDSWithdrawn          Action = "zones.dnssec.ds-withdrawn"
	DNSSECStep                 Action = "zones.dnssec.step"
	DNSSECLoadKeys             Action = "zones.dnssec.loadkeys"
	NotifyZone                 Action = "zones.notify"
	RefreshZone                Action = "zones.refresh"
	RetransferZone             Action = "zones.retransfer"
	ReloadRedirect             Action = "zones.redirect.reload"
	CheckTransport             Action = "http.transport"
	StartService               Action = "service.start"
	StopService                Action = "service.stop"
	RestartService             Action = "service.restart"
	CheckConfiguration         Action = "configuration.check"
	Reconfigure                Action = "service.reconfigure"
	ReloadPrimary              Action = "zones.reload"
	FlushCache                 Action = "cache.flush"
	FlushCacheName             Action = "cache.flushname"
	FlushCacheTree             Action = "cache.flushtree"
	QueryDNS                   Action = "dns.query"
)

func Actions() []Action {
	return []Action{
		SignIn, SignOut, CreateAccount, InviteAccount, RenewInvitation, AcceptInvitation,
		UpdateRole, RevokeSessions, UpdatePreference, ViewPage, PreviewDraft, ActivateDraft, ExportZone, CheckTransport,
		ExportDS, DNSSECRollover, DNSSECDSPublished, DNSSECDSWithdrawn, DNSSECStep, DNSSECLoadKeys,
		NotifyZone, RefreshZone, RetransferZone, ReloadRedirect,
		PreviewConfigurationDraft, ActivateConfigurationDraft, StartService, StopService, RestartService,
		CheckConfiguration, Reconfigure, ReloadPrimary, FlushCache, FlushCacheName, FlushCacheTree, QueryDNS,
	}
}

func (a Action) Valid() bool {
	return slices.Contains(Actions(), a)
}

type Result string

const (
	Succeeded       Result = "succeeded"
	Unauthenticated Result = "unauthenticated"
	Forbidden       Result = "forbidden"
	InvalidCSRF     Result = "invalid_csrf"
	InvalidInput    Result = "invalid_input"
	InvalidLogin    Result = "invalid_credentials"
	Failed          Result = "failed"
	Unconfirmed     Result = "unconfirmed"
)

func Results() []Result {
	return []Result{Succeeded, Unauthenticated, Forbidden, InvalidCSRF, InvalidInput, InvalidLogin, Failed, Unconfirmed}
}

func (r Result) Valid() bool {
	return slices.Contains(Results(), r)
}

// Event carries stable identifiers and results. Targets come from resolved
// application objects. Request URLs, input, and underlying errors stay outside the event.
type Event struct {
	Actor  core.ID
	Time   time.Time
	Target access.Object
	Action Action
	Result Result
}

type Record func(context.Context, Event)

func NewRecorder(logger *slog.Logger) Record {
	return func(ctx context.Context, event Event) {
		actor := string(event.Actor)
		if actor == "" {
			actor = "anonymous"
		}
		logger.LogAttrs(ctx, slog.LevelInfo, "application event",
			slog.String("actor", actor),
			slog.Time("occurred_at", event.Time),
			slog.Group("target", "kind", string(event.Target.Kind), "id", event.Target.ID),
			slog.String("action", string(event.Action)),
			slog.String("result", string(event.Result)),
		)
	}
}
