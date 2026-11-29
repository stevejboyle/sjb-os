package daemon

import (
	"path/filepath"
	"testing"
)

// staleTLSD is a tlsd that may be running a binary an upgrade replaced.
type staleTLSD struct {
	fakeTLSD
	stale    bool
	restarts int
}

func (f *staleTLSD) Stale() (bool, string, error) { return f.stale, "test", nil }
func (f *staleTLSD) Restart() error               { f.restarts++; return nil }

// The first decryption sync of an ngfwd (its start) restarts a tlsd left on
// a replaced binary, once; a current one, or decryption off, is left alone.
func TestRestartsStaleTLSDOnce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stale   bool
		decrypt bool
		want    int
	}{
		{"stale, decrypting", true, true, 1},
		{"current, decrypting", false, true, 0},
		{"stale, decryption off", true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := setup(t)
			ft := &staleTLSD{fakeTLSD: fakeTLSD{running: true, answering: true}, stale: tc.stale}
			dir := t.TempDir()
			d.SetDecrypt(ft, filepath.Join(dir, "ca"), filepath.Join(dir, "policy.json"))
			cfg := string(lab(t))
			if tc.decrypt {
				cfg += decryptCfg
			}
			if err := d.SetCandidate([]byte(cfg)); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Commit("t", "decrypt", 0); err != nil {
				t.Fatal(err)
			}
			d.mu.Lock()
			d.syncDecryptLocked(true) // a later commit or re-apply: no second check
			d.mu.Unlock()
			if ft.restarts != tc.want {
				t.Fatalf("restarted %d times, want %d", ft.restarts, tc.want)
			}
		})
	}
}
