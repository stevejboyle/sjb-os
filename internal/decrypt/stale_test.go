package decrypt

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStaleBinary(t *testing.T) {
	dir := t.TempDir()
	put := func(n, c string) string {
		p := filepath.Join(dir, n)
		os.WriteFile(p, []byte(c), 0o755)
		return p
	}
	installed := put("tlsd", "tlsd new")
	if stale, _, err := staleBinary(put("same", "tlsd new"), installed); err != nil || stale {
		t.Fatalf("same content: stale %v %v (a rewrite with the same content isn't stale)", stale, err)
	}
	if stale, why, err := staleBinary(put("old", "tlsd old"), installed); err != nil || !stale || why == "" {
		t.Fatalf("older binary: stale %v %q %v", stale, why, err)
	}
	if _, _, err := staleBinary(filepath.Join(dir, "gone"), installed); err == nil {
		t.Fatal("an unreadable running binary must be an error, not 'current'")
	}
}
