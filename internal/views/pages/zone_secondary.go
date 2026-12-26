package pages

import "github.com/dlukt/bind-admin/internal/bind"

type SecondaryDeclarationData struct {
	Zone          ZoneRow
	Views         []bind.DraftView
	Problem       BindProblem
	Primaries     string
	KeepPrimaries bool
	File          string
}

func (data SecondaryDeclarationData) editing() bool { return data.Zone.URL != "" }

func (data SecondaryDeclarationData) returnURL() string {
	if data.editing() {
		return data.Zone.URL
	}
	return "/zones"
}
