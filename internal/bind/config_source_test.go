package bind

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigSourcePreservesPhysicalFragments(t *testing.T) {
	cfg := testConfig(t)
	cfg.WriteRoots = append(cfg.WriteRoots, cfg.WorkDir)
	child := filepath.Join(cfg.WorkDir, "options.inc")
	key := filepath.Join(cfg.WorkDir, "key.inc")
	writeFile(t, cfg.MainConfig, "options { include \"options.inc\"; };\nkey control { include \"key.inc\"; \"private-cross-file-value\"; };\n")
	const original = "\r\n# private-comment\r\n\tminimal-responses yes;  \r\n\t// private-tail\n\tversion \"before\";"
	writeFile(t, child, original)
	writeFile(t, key, "algorithm hmac-sha256; secret")
	b := openInstance(t, cfg)
	source, err := b.ReadConfigSource(t.Context(), child)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-comment", "private-tail"} {
		if strings.Contains(source.Text, secret) {
			t.Fatal("editor exposed an original comment")
		}
	}
	noChange, err := b.ProposeConfigDraft(t.Context(), source, source.Text)
	if err != nil || len(noChange.Preview().Files) != 0 {
		t.Fatalf("unchanged textarea created an edit: %v", err)
	}

	text := strings.Replace(source.Text, "minimal-responses yes", "minimal-responses no", 1)
	text = strings.ReplaceAll(text, "\n", "\r\n") // HTML form line endings
	draft, err := b.ProposeConfigDraft(t.Context(), source, text)
	if err != nil {
		t.Fatal(err)
	}
	preview := draft.Preview()
	want := strings.Replace(original, "minimal-responses yes", "minimal-responses no", 1)
	if len(draft.files) != 1 || draft.files[0].After != want || draft.files[0].Base.Path != child {
		t.Fatal("source edit changed bytes outside the selected directive")
	}
	if len(preview.Files) != 1 || !preview.Reconfigure || !strings.Contains(preview.Files[0].Text, "+\tminimal-responses no;  ") {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	assertFileText(t, child, original)

	parent, err := b.ReadConfigSource(t.Context(), cfg.MainConfig)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(parent.Text, "private-cross-file-value") || !strings.Contains(parent.Text, "[redacted:1]") {
		t.Fatal("parent leaked the value of a directive started in an include")
	}
	for name, input := range map[string]string{
		"removed": strings.Replace(parent.Text, "/* [redacted:1] */", "\"replacement\"", 1),
		"moved":   strings.Replace(parent.Text, "include \"key.inc\"; /* [redacted:1] */", "version /* [redacted:1] */", 1),
		"added":   parent.Text + "key next { algorithm hmac-sha256; secret \"new-secret\"; };\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := b.ProposeConfigDraft(t.Context(), parent, input); !errors.Is(err, ErrConfigSourceMasked) {
				t.Fatalf("protected edit was not rejected: %v", err)
			}
		})
	}
	keySource, err := b.ReadConfigSource(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ProposeConfigDraft(t.Context(), keySource, "algorithm hmac-sha256; version"); !errors.Is(err, ErrConfigSourceMasked) {
		t.Fatalf("changing a directive in a fragment exposed its argument in the parent: %v", err)
	}
}

func TestConfigSourceTargetsAndGraphRevision(t *testing.T) {
	cfg := testConfig(t)
	writeFile(t, cfg.MainConfig, "options { recursion no; };\n")
	b := openInstance(t, cfg)
	if _, err := b.ReadConfigSource(t.Context(), cfg.MainConfig); !errors.Is(err, ErrOutsideRoots) {
		t.Fatalf("read-only main configuration became editable: %v", err)
	}
	cfg.WriteRoots = append(cfg.WriteRoots, cfg.WorkDir)
	b = openInstance(t, cfg)
	unreferenced := filepath.Join(cfg.WorkDir, "unreferenced.conf")
	writeFile(t, unreferenced, "acl current { none; };\n")
	if _, err := b.ReadConfigSource(t.Context(), unreferenced); !errors.Is(err, ErrConfigSourceTarget) {
		t.Fatalf("path outside the live include graph became editable: %v", err)
	}
	source, err := b.ReadConfigSource(t.Context(), cfg.MainConfig)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.conf")
	writeFile(t, outside, "acl blocked { none; };\n")
	if _, err := b.ProposeConfigDraft(t.Context(), source, source.Text+"include \""+outside+"\";\n"); !errors.Is(err, ErrOutsideRoots) {
		t.Fatalf("candidate opened an unapproved include: %v", err)
	}
	draft, err := b.ProposeConfigDraft(t.Context(), source, source.Text+"include \"unreferenced.conf\";\n")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, unreferenced, "acl changed { none; };\n")
	result, err := b.ApplyDraft(t.Context(), draft)
	if !errors.Is(err, ErrDraftConflict) || result.ConflictDraft() != nil {
		t.Fatalf("changed include was not treated as a stale source edit: %v", err)
	}
	assertFileText(t, cfg.MainConfig, source.Text)
}

func TestConfigSourcePrivateValues(t *testing.T) {
	cfg := testConfig(t)
	cfg.WriteRoots = append(cfg.WriteRoots, cfg.WorkDir)
	const text = `options { cookie-secret "private-cookie"; };
tls secure { key-file "private-tls-key"; cert-file "private-tls-cert"; };
key "control" { algorithm hmac-sha256; SECRET "private-rndc"; }; /* private-trailing-comment */
dlz "search" { database "private-user private-password"; };
plugin query "/tmp/library.so" { private-module-arguments; };
`
	writeFile(t, cfg.MainConfig, text)
	b := openInstance(t, cfg)
	source, err := b.ReadConfigSource(t.Context(), cfg.MainConfig)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-cookie", "private-tls-key", "private-tls-cert", "private-rndc",
		"private-trailing-comment", "private-user", "private-password", "private-module-arguments"} {
		if strings.Contains(source.Text, secret) {
			t.Fatalf("editor exposed %s from the test fixture", secret)
		}
	}
	draft, err := b.ProposeConfigDraft(t.Context(), source, strings.Replace(source.Text, "cookie-secret ", "version \"config-editor\"; cookie-secret ", 1))
	if err != nil {
		t.Fatal(err)
	}
	diff := draft.Preview().Files[0].Text
	if strings.Contains(diff, "private-cookie") || !strings.Contains(diff, "[redacted]") || !strings.Contains(diff, "config-editor") {
		t.Fatal("diff did not mask the nearby cookie or show the changed directive")
	}
}
