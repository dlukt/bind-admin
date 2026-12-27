package http

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/a-h/templ"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

func (h *handler) renderConfiguration(w http.ResponseWriter, r *http.Request, page layouts.ApplicationPage, status int) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	term, valid := bindSearchQuery(query)
	kind := query.Get("kind")
	switch kind {
	case "", "files", "includes", "views", "directives":
	default:
		valid = false
	}
	if err != nil || !valid {
		h.requestError(w, r, http.StatusBadRequest, "BindFiltersInvalid")
		return
	}
	data := pages.ConfigurationData{
		Filter:  pages.ConfigurationFilter{Query: term, Kind: kind},
		CanEdit: h.grants.Allows(requestIdentity(r).user, editConfiguration),
	}
	inventory, problem := h.bindInventory(r)
	data.Problem = problem
	if inventory != nil {
		h.configurationResults(r, inventory, &data)
	}
	path := bindPath(page.Section.Path, "q", term, "kind", kind)
	h.bindResponse(w, r, page, status, path, datastar.Element{
		ID: pages.ConfigurationResultsID, Component: pages.ConfigurationResults(page.Locale, data),
	}, func(page layouts.ApplicationPage) templ.Component { return pages.Configuration(page, data) })
}

func (h *handler) configurationResults(r *http.Request, inventory *bind.Inventory, data *pages.ConfigurationData) {
	allowed := make(map[string]bool)
	for _, name := range inventory.Files {
		if h.readBindObject(r, access.Configuration, name) {
			allowed[name] = true
		}
	}
	readFile := func(path string) bool { return allowed[path] }
	term, kind := strings.ToLower(data.Filter.Query), data.Filter.Kind
	if allowed[inventory.MainConfig] {
		data.MainConfig = inventory.MainConfig
	}
	if kind == "" || kind == "files" {
		if data.CanEdit {
			data.SourceURLs = make(map[string]string)
		}
		for _, name := range inventory.Files {
			if allowed[name] && bindMatch(term, name) {
				data.Files = append(data.Files, name)
				if data.SourceURLs != nil && validConfigurationSourcePath(name) && h.bind.CheckConfigSource(inventory, name) == nil {
					data.SourceURLs[name] = configurationSourceURL(name)
				}
			}
		}
	}
	if kind == "" || kind == "includes" {
		for _, include := range inventory.Includes {
			if allowed[include.Source.File] && allowed[include.Target] &&
				include.Source.ArgumentsAllowed(readFile) && bindMatch(term, include.Source.File, include.Target, include.Name, "include") {
				data.Includes = append(data.Includes, include)
			}
		}
	}
	if kind == "" || kind == "views" {
		for _, view := range inventory.Views {
			source := view.Source.File
			if view.Implicit {
				source = inventory.MainConfig
			}
			if !allowed[source] || !view.Source.ArgumentsAllowed(readFile) ||
				!bindMatch(term, view.Name, view.Class, source) {
				continue
			}
			entry := pages.ConfigurationView{Name: view.Name, Class: view.Class, Source: view.Source, Implicit: view.Implicit}
			for _, option := range bind.ReadableOptions(view.EffectiveOptions) {
				if option.Name == "recursion" && allowed[option.Source.File] && option.Source.ArgumentsAllowed(readFile) {
					entry.Recursion = option.Value
				}
			}
			data.Views = append(data.Views, entry)
		}
	}
	if kind == "" || kind == "directives" {
		indexes := make(map[string]int, len(inventory.Files))
		directives := bind.ReadableOptions(inventory.GlobalOptions)
		for index, name := range inventory.Files {
			indexes[name] = index
			if allowed[name] {
				directives = append(directives, inventory.ConfigurationBlocks(name)...)
			}
		}
		for _, directive := range directives {
			if !directive.Source.ArgumentsAllowed(readFile) {
				directive.Value = ""
			}
			if allowed[directive.Source.File] && bindMatch(term, directive.Name, directive.Value, directive.Source.File) {
				data.Directives = append(data.Directives, directive)
			}
		}
		slices.SortStableFunc(data.Directives, func(a, b bind.DirectiveSummary) int {
			if order := cmp.Compare(indexes[a.Source.File], indexes[b.Source.File]); order != 0 {
				return order
			}
			return cmp.Compare(a.Source.Offset, b.Source.Offset)
		})
	}
}
