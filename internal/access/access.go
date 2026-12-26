// Package access defines authorization for authenticated accounts and BIND objects.
package access

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/deicod/auth/core"
)

type Kind string

const (
	Overview       Kind = "overview"
	Configuration  Kind = "configuration"
	Zones          Kind = "zones"
	Operations     Kind = "operations"
	Administration Kind = "administration"
	Account        Kind = "account"
	Session        Kind = "session"
	Preferences    Kind = "preferences"
	HTTP           Kind = "http"
)

// Object identifies a server-resolved target. A category has no ID. Individual
// BIND objects use canonical IDs, including the view and class for a zone.
type Object struct {
	Kind Kind   `json:"kind"`
	ID   string `json:"id,omitempty"`
}

type Permission uint8

const (
	Read Permission = iota + 1
	Edit
	Operate
	ManageAccounts
	UseOwnSession
	SetOwnPreferences
)

type Rule struct {
	Permission Permission
	Object     Object
}

// Grants holds the installation's read grants keyed by immutable account IDs.
// Its zero value grants no private objects.
type Grants struct {
	accounts map[core.ID][]Object
}

func ParseGrants(raw string) (Grants, error) {
	if raw == "" {
		return Grants{}, nil
	}
	errInvalid := errors.New("BIND_ADMIN_READ_GRANTS must be a JSON object of account IDs mapped to configuration or zones grants")
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var accounts map[core.ID][]Object
	if err := decoder.Decode(&accounts); err != nil || accounts == nil {
		return Grants{}, errInvalid
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Grants{}, errInvalid
	}
	for account, objects := range accounts {
		if strings.TrimSpace(string(account)) == "" || objects == nil {
			return Grants{}, errInvalid
		}
		for _, object := range objects {
			if object.Kind != Configuration && object.Kind != Zones {
				return Grants{}, errInvalid
			}
		}
	}
	return Grants{accounts: accounts}, nil
}

// Allows checks the account's current role. A grant on an individual object
// also permits opening its category. Each item in that category requires its own check.
func (g Grants) Allows(user core.UserPublic, rule Rule) bool {
	if user.ID == "" || (user.Role != core.RoleAdmin && user.Role != core.RoleUser) {
		return false
	}
	admin := user.Role == core.RoleAdmin
	switch rule.Permission {
	case UseOwnSession:
		return rule.Object == (Object{Kind: Session})
	case SetOwnPreferences:
		return rule.Object == (Object{Kind: Preferences})
	case Edit:
		return admin && (rule.Object.Kind == Configuration || rule.Object.Kind == Zones)
	case Operate:
		return admin && (rule.Object.Kind == Operations || rule.Object.Kind == Zones)
	case ManageAccounts:
		return admin && rule.Object.Kind == Administration
	case Read:
		return g.canRead(user.ID, admin, rule.Object)
	default:
		return false
	}
}

func (g Grants) canRead(account core.ID, admin bool, object Object) bool {
	switch object.Kind {
	case Overview, Operations:
		return object.ID == "" || admin
	case Configuration, Zones:
		if admin {
			return true
		}
		for _, grant := range g.accounts[account] {
			if grant.Kind == object.Kind && (object.ID == "" || grant.ID == object.ID) {
				return true
			}
		}
	}
	return false
}
