package localize

import (
	"embed"
	"fmt"

	"github.com/nicksnyder/go-i18n/v2/i18n"
	"golang.org/x/text/language"
)

//go:embed active.*.json
var catalogs embed.FS

var languages = []language.Tag{language.English, language.German}
var matcher = language.NewMatcher(languages)

type Catalog struct {
	bundle *i18n.Bundle
}

func New() (*Catalog, error) {
	bundle := i18n.NewBundle(language.English)
	for _, tag := range languages {
		if _, err := bundle.LoadMessageFileFS(catalogs, "active."+tag.String()+".json"); err != nil {
			return nil, fmt.Errorf("load translations: %w", err)
		}
	}
	return &Catalog{bundle: bundle}, nil
}

type Locale struct {
	Language  string
	localizer *i18n.Localizer
}

func Supported(code string) bool {
	for _, tag := range languages {
		if tag.String() == code {
			return true
		}
	}
	return false
}

// Resolve uses the saved choice before negotiating with the browser.
func (c *Catalog) Resolve(saved, acceptLanguage string) Locale {
	code := saved
	if !Supported(code) {
		_, index := language.MatchStrings(matcher, acceptLanguage)
		code = languages[index].String()
	}
	return Locale{Language: code, localizer: i18n.NewLocalizer(c.bundle, code)}
}

// Text translates a catalog message. Pass BIND syntax and diagnostics directly
// to the view as data so their contents retain their original spelling.
func (l Locale) Text(id string) string {
	text, _ := l.localizer.Localize(&i18n.LocalizeConfig{MessageID: id})
	if text != "" {
		return text
	}
	return id
}
