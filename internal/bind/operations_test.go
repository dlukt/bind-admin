package bind

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCacheUsesAdvertisedCommandsAndExactView(t *testing.T) {
	cfg := testConfig(t)
	writeFile(t, cfg.MainConfig, `view "customer west" IN {};
view "overlap" IN {};
view "Overlap" CH {};
`)
	calls := filepath.Join(cfg.WorkDir, "cache-calls")
	cfg.RNDC.Port = 19530
	cfg.Tools.RNDC = script(t, cfg.WorkDir, "rndc", `
if [ "$1" = -h ]; then
	cat >&2 <<'HELP'
Usage: rndc ...
  flush   Flushes all caches.
  flushname name [view]
  flushtree name
  halt
HELP
else
	printf '<%s>\n' "$@" >> '`+calls+`'
fi
`)
	b := openInstance(t, cfg)
	ctx := t.Context()
	targets, err := b.OperationTargets(ctx)
	if err != nil || !slices.Equal(targets.CacheViews, []string{"customer west"}) {
		t.Fatalf("cache views = %+v, %v", targets, err)
	}
	for _, tc := range []struct {
		action     CacheAction
		view, name string
		want       error
	}{
		{FlushCache, "customer west", "", ErrCacheUnavailable},
		{FlushCacheTree, "customer west", "example.test.", ErrCacheUnavailable},
		{FlushCacheName, "overlap", "example.test.", ErrCacheView},
		{FlushCacheName, "customer west", ".", ErrOperationInput},
		{FlushCacheName, "customer west", "test.example. extra", ErrOperationInput},
		{FlushCacheName, "", "example.test.", ErrOperationInput},
		{CacheAction("halt"), "customer west", "", ErrOperationInput},
	} {
		if _, err := b.Flush(ctx, tc.action, tc.view, tc.name); !errors.Is(err, tc.want) {
			t.Errorf("flush %q %q %q = %v, want %v", tc.action, tc.view, tc.name, err, tc.want)
		}
	}
	if _, err := os.Stat(calls); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected action ran rndc: %v", err)
	}
	if name, err := b.Flush(ctx, FlushCacheName, "customer west", "Example.TEST"); err != nil || name != "example.test." {
		t.Fatalf("valid cache action = %q, %v", name, err)
	}
	output, err := os.ReadFile(calls)
	want := []string{"<-p>", "<19530>", "<flushname>", "<example.test.>", `<"customer west">`}
	if err != nil || !slices.Equal(strings.FieldsFunc(string(output), func(r rune) bool { return r == '\n' }), want) {
		t.Fatalf("rndc arguments = %q, %v, want %q", output, err, want)
	}
}
