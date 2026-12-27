package bind

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
)

func TestInlineSigningSourceSelection(t *testing.T) {
	cfg := testConfig(t)
	writeFile(t, cfg.MainConfig, `
options { dnssec-policy default; };
dnssec-policy "in-place" {
    keys { csk lifetime unlimited algorithm ecdsap256sha256; };
    inline-signing no;
};
view "internal" {
    dnssec-policy "in-place";
    zone "dynamic-in-place.test" {
        type primary;
        file "in-place.db";
        update-policy local;
    };
    zone "explicit-inline.test" {
        type primary;
        file "dynamic.db";
        inline-signing yes;
        update-policy local;
        sig-signing-type 65281;
    };
};
view "public" {
    zone "default-inline.test" { type primary; file "static.db"; };
    zone "disable-inline.test" { type primary; file "disabled.db"; inline-signing no; update-policy local; };
    zone "policy-none.test" { type primary; file "plain.db"; dnssec-policy none; };
};
`)
	b := openInstance(t, cfg)
	inventory, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		view, name                    string
		inline, staticSource, dynamic bool
	}{
		{"internal", "dynamic-in-place.test.", false, false, false},
		{"internal", "explicit-inline.test.", true, false, true},
		{"public", "default-inline.test.", true, true, false},
		{"public", "disable-inline.test.", false, false, false},
		{"public", "policy-none.test.", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zone := requireZone(t, inventory, ZoneID{tc.view, "IN", tc.name})
			if zone.InlineSigning != tc.inline || zone.HasStaticPrimarySource() != tc.staticSource || zone.IsDynamicPrimary() != tc.dynamic {
				t.Fatalf("configured inline signing = %t, static source = %t, dynamic update = %t",
					zone.InlineSigning, zone.HasStaticPrimarySource(), zone.IsDynamicPrimary())
			}
			if tc.dynamic && (zone.RecordWritableByUpdate(65281) || !zone.RecordWritableByUpdate(65280)) {
				t.Fatal("configured signing-state type was not reserved")
			}
		})
	}
}

func TestSigningArtifactsCannotBecomeEditableSources(t *testing.T) {
	cfg := testConfig(t)
	cfg.WriteRoots = []string{cfg.WorkDir}
	writeFile(t, cfg.MainConfig, `
zone "provider.test" { type primary; file "source.db"; dnssec-policy default; };
zone "consumer.test" { type primary; file "alias.db"; };
`)
	// Give the generated path valid masterfile syntax so only its ownership
	// prevents it from entering the file editor through an alias.
	artifact := filepath.Join(cfg.WorkDir, "source.db.signed")
	writeFile(t, artifact, serialFixtureMaster("1"))
	link(t, artifact, filepath.Join(cfg.WorkDir, "alias.db"))
	b := openInstance(t, cfg)
	inventory, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	id := ZoneID{View: DefaultView, Class: "IN", Name: "consumer.test."}
	if _, err := b.ReadStaticPrimarySource(t.Context(), inventory, requireZone(t, inventory, id)); !errors.Is(err, ErrInlineSigningSource) {
		t.Fatalf("read a signing artifact through a source alias: %v", err)
	}
	change := DraftChange{Zone: id, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.9")}}
	if _, err := b.ProposeDraft(t.Context(), change); !errors.Is(err, ErrInlineSigningSource) {
		t.Fatalf("draft touched a signing artifact through a source alias: %v", err)
	}
}
