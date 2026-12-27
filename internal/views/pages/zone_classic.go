package pages

import (
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/namedzone"
)

type ClassicZoneData struct {
	Zone             ZoneRow
	Kind             namedzone.ZoneType
	Views            []bind.DraftView
	Fields           []ClassicZoneField
	Problem          BindProblem
	ConfigurationURL string
}

type ClassicZoneField struct {
	Name     string
	Value    string
	Editable bool
}

func (data ClassicZoneData) editing() bool { return data.Zone.URL != "" }

func (data ClassicZoneData) rootOnly() bool {
	return data.Kind == namedzone.ZoneHint || data.Kind == namedzone.ZoneRedirect
}

func (data ClassicZoneData) returnURL() string {
	if data.editing() {
		return data.Zone.URL
	}
	return "/zones"
}

func (data ClassicZoneData) fileHelp() string {
	switch data.Kind {
	case namedzone.ZoneHint:
		return "BindClassicFileRead"
	case namedzone.ZoneRedirect:
		return "BindClassicFileRedirect"
	default:
		return "BindSecondaryFileHelp"
	}
}
