package timesync

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSync(t *testing.T) {
	dir := t.TempDir()
	restarts := 0
	ts := &Timesyncd{Dir: filepath.Join(dir, "timesyncd.conf.d"), Restart: func() error { restarts++; return nil }}
	if changed, err := ts.Sync(nil); changed || err != nil || restarts != 0 {
		t.Fatalf("nothing configured, nothing there: %v %v %d", changed, err, restarts)
	}
	if changed, err := ts.Sync([]string{"time.example.com", "192.0.2.1"}); !changed || err != nil || restarts != 1 {
		t.Fatalf("servers set: %v %v %d", changed, err, restarts)
	}
	b, _ := os.ReadFile(filepath.Join(ts.Dir, DropIn))
	if want := "[Time]\nNTP=time.example.com 192.0.2.1\n"; string(b[len(b)-len(want):]) != want {
		t.Errorf("drop-in:\n%s", b)
	}
	if changed, _ := ts.Sync([]string{"time.example.com", "192.0.2.1"}); changed || restarts != 1 {
		t.Error("an unchanged list restarted timesyncd")
	}
	if changed, err := ts.Sync(nil); !changed || err != nil || restarts != 2 {
		t.Fatalf("back to Debian's pool: %v %v", changed, err)
	}
	if _, err := os.Stat(filepath.Join(ts.Dir, DropIn)); !os.IsNotExist(err) {
		t.Error("the drop-in is still there")
	}
}

func TestValidServer(t *testing.T) {
	for s, want := range map[string]bool{
		"time.example.com": true, "192.0.2.1": true, "pool": false, "2001:db8::1": false,
		"bad name.com": false, "-x.example.com": false, "": false,
	} {
		if ValidServer(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}
