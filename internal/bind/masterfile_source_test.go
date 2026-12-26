package bind

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestDraftMasterSourceEditsRepeatedInclude(t *testing.T) {
	cfg := writableConfig(t)
	main := filepath.Join(cfg.WorkDir, "main.db")
	child := filepath.Join(cfg.WorkDir, "repeated.db")
	added := filepath.Join(cfg.WorkDir, "added.db")
	writeFile(t, cfg.MainConfig, `zone "example.test" { type primary; file "main.db"; };`)
	const root = "\r\n" + masterApex + "$INCLUDE repeated.db first\r\n$INCLUDE repeated.db second\r\n"
	const records = "\r\n$GENERATE 1-2 item-$ A 192.0.2.$ ; private generated comment\r\n" +
		"notice TXT ( \"private first chunk\" ; private continuation comment\n\t\"private second chunk\" )\r\n" +
		"same AAAA 2001:db8::1 ; private trailing comment"
	writeFile(t, main, root)
	writeFile(t, child, records)
	writeFile(t, added, "more AAAA 2001:db8::9\n")
	b := openInstance(t, cfg)
	master := testMaster(t, b, cfg.WorkDir, "", main)
	if _, err := b.ProposeRRsetEdits(t.Context(), master, changeRRset("item-1.first", dns.TypeA, 300, "192.0.2.11")); !errors.Is(err, ErrSourceModeRequired) {
		t.Fatalf("structured edit did not require source mode: %v", err)
	}
	if paths := b.EditableMasterSourcePaths(master); !slices.Equal(paths, []string{main, child}) {
		t.Fatalf("editable source paths = %v", paths)
	}
	view, err := b.EditableMasterSource(master, child)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(view.Text, "private") || !strings.Contains(view.Text, "$GENERATE 1-2 item-$ A 192.0.2.$ ;[redacted:") ||
		strings.Count(view.Text, "\n") != strings.Count(records, "\n") || !strings.HasPrefix(view.Text, "\n") {
		t.Fatalf("unexpected source projection: %q", view.Text)
	}
	propose := func(text string) (*Draft, error) {
		return b.ProposeDraft(t.Context(), DraftChange{Zone: master.Zone(), MasterSource: &MasterSourceChange{
			Path: child, Revision: view.Revision, Text: strings.ReplaceAll(text, "\n", "\r\n"),
		}})
	}
	noChange, err := propose(view.Text)
	if err != nil || len(noChange.CandidateFiles()) != 0 {
		t.Fatalf("unedited source proposed changes: %+v, %v", noChange, err)
	}
	outside := filepath.Join(t.TempDir(), "outside.db")
	writeFile(t, outside, "outside A 192.0.2.55\n")
	if _, err := propose(view.Text + "\n$INCLUDE " + outside + "\n"); !errors.Is(err, ErrOutsideRoots) {
		t.Fatalf("an ungranted include returned %v", err)
	}
	invalid := strings.Replace(view.Text, "192.0.2.$", "192.0.2.900", 1)
	_, err = propose(invalid)
	var diagnostic *MasterFileError
	if !errors.Is(err, ErrMasterSyntax) || !errors.As(err, &diagnostic) || diagnostic.Source.File != child || diagnostic.Source.Line != 2 {
		t.Fatalf("invalid source diagnostic = %+v, %v", diagnostic, err)
	}
	changed := strings.Replace(view.Text, "192.0.2.$", "192.0.2.1$", 1)
	changed = strings.Replace(changed, "2001:db8::1", "2001:db8::2", 1) + "\n$INCLUDE added.db\n"
	draft, err := propose(changed)
	if err != nil {
		t.Fatal(err)
	}
	files := draft.CandidateFiles()
	if len(files) != 2 {
		t.Fatalf("candidate files = %d, want include and SOA source", len(files))
	}
	wantRoot := strings.Replace(root, "hostmaster 1", "hostmaster 2", 1)
	wantChild := strings.Replace(records, "192.0.2.$", "192.0.2.1$", 1)
	wantChild = strings.Replace(wantChild, "2001:db8::1", "2001:db8::2", 1) + "\r\n$INCLUDE added.db\r\n"
	if files[0].Base.Path != main || files[0].After != wantRoot || files[1].Base.Path != child || files[1].After != wantChild {
		t.Fatalf("unexpected source candidate: %+v", files)
	}
	if !slices.ContainsFunc(draft.BaseRevisions(), func(revision FileRevision) bool { return revision.Path == added }) {
		t.Fatal("draft did not guard the newly included file")
	}
	preview := draft.Preview()
	assertProposedSerial(t, preview, master.Zone(), 2)
	if preview.Reconfigure || !slices.Equal(preview.Reload, []ZoneID{master.Zone()}) {
		t.Fatalf("source preview planned unexpected activation: %+v", preview)
	}
	for _, file := range preview.Files {
		if strings.Contains(file.Text, "private") || strings.Contains(file.Text, "added.db") {
			t.Fatalf("source diff exposed masked content: %q", file.Text)
		}
	}
	assertFileText(t, main, root)
	assertFileText(t, child, records)
	writeFile(t, main, root+"; a concurrent edit to the source graph\n")
	if _, err := propose(changed); !errors.Is(err, ErrDraftConflict) {
		t.Fatalf("stale source editor returned %v", err)
	}
}

func TestMasterSourceMasksCannotBecomeVisibleData(t *testing.T) {
	const original = "@ NS host ; hidden comment\r\n$INCLUDE \"private-file.inc\" first\nmessage TXT \"hidden chunk\"\r\n"
	const revision = "testrevision012345"
	projected, err := projectMasterSource(original, revision)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(projected.text, "hidden") || strings.Contains(projected.text, "private-file") {
		t.Fatalf("source projection = %q", projected.text)
	}
	for _, input := range []string{
		strings.Replace(projected.text, ";[redacted", "[redacted", 1),
		strings.Replace(projected.text, "$INCLUDE ", "message TXT ", 1),
		strings.Replace(projected.text, "message TXT", "message NS", 1),
		projected.text + "second TXT " + projected.prefix + "3]\n",
	} {
		if _, err := projected.restore(input); !errors.Is(err, ErrMasterSourceMask) {
			t.Errorf("unsafe edit accepted with %v", err)
		}
	}
	restored, err := projected.restore(projected.text)
	if err != nil || restored != original {
		t.Fatalf("round trip = %q, %v", restored, err)
	}
}

func TestMasterSourcePreservesBareCarriageReturnInComment(t *testing.T) {
	const original = "host A 192.0.2.1 ; private first part\rprivate second part\r\n"
	projected, err := projectMasterSource(original, "testrevision012345")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(projected.text, "\n") != 1 || strings.Contains(projected.text, "private") {
		t.Fatalf("source projection = %q", projected.text)
	}
	updated := strings.Replace(normalizeSourceNewlines(projected.text), "192.0.2.1", "192.0.2.2", 1)
	restored, err := projected.restore(restoreSourceLineEndings(projected.text, updated))
	if err != nil {
		t.Fatal(err)
	}
	if actual, want := spliceMasterText(original, masterSourceReplacements(original, restored)), strings.Replace(original, "192.0.2.1", "192.0.2.2", 1); actual != want {
		t.Fatalf("source changed protected comment bytes: %q, want %q", actual, want)
	}
}

func TestMasterSourcePreservesLinesBetweenRepeatedText(t *testing.T) {
	const original = "first A 192.0.2.1\nkeep A 192.0.2.2\r\nrepeated A 192.0.2.3\nlast A 192.0.2.4\n"
	const submitted = "repeated A 192.0.2.3\nkeep A 192.0.2.2\nrepeated A 192.0.2.3\nlast A 192.0.2.5\n"
	const want = "repeated A 192.0.2.3\nkeep A 192.0.2.2\r\nrepeated A 192.0.2.3\nlast A 192.0.2.5\n"
	if actual := spliceMasterText(original, masterSourceReplacements(original, restoreSourceLineEndings(original, submitted))); actual != want {
		t.Fatalf("source changed bytes between edits: %q, want %q", actual, want)
	}
}
