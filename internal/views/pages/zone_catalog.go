package pages

import "github.com/dlukt/bind-admin/internal/bind"

type CatalogZonesData struct {
	Problem  BindProblem
	Catalogs []CatalogReference
	Selected *CatalogDetailsData
}

type CatalogReference struct {
	ID     bind.ZoneID
	Source bind.Source
	URL    string
}

type CatalogDetailsData struct {
	Reference        CatalogReference
	Zone             ZoneDetailsData
	Problem          BindProblem
	ConfigurationURL string
	Version          string
	Serial           uint32
	Live             bool
	File             string
	Members          []CatalogMemberRow
	Query            string
	PrevURL, NextURL string
}

type CatalogMemberRow struct {
	Name, Owner, URL string
	Source           bind.Source
}
