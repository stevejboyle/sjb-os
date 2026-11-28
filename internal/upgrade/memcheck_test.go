package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFreeMemory(t *testing.T) {
	p := filepath.Join(t.TempDir(), "meminfo")
	old := meminfoPath
	meminfoPath = p
	t.Cleanup(func() { meminfoPath = old })

	os.WriteFile(p, []byte("MemTotal:        4015108 kB\nMemFree:          100000 kB\nMemAvailable:     200000 kB\nSwapTotal:       1048572 kB\nSwapFree:          50000 kB\n"), 0o644)
	free, ok, err := FreeMemory()
	if err != nil || !ok || free != (200000+50000)<<10 {
		t.Fatalf("free %d ok %v err %v", free, ok, err)
	}
	os.WriteFile(p, []byte("MemTotal: 1 kB\n"), 0o644)
	if _, _, err := FreeMemory(); err == nil {
		t.Fatal("no MemAvailable accepted")
	}
	os.Remove(p)
	if _, ok, err := FreeMemory(); ok || err != nil {
		t.Fatalf("no /proc/meminfo: ok %v err %v", ok, err)
	}
}

func TestCheckMemory(t *testing.T) {
	for _, tt := range []struct {
		free uint64
		ok   bool
		err  error
		want string
	}{
		{MinFreeMemory, true, nil, ""},
		{4 << 30, true, nil, ""},
		{MinFreeMemory - 1, true, nil, "255 MiB available, 256 MiB needed"},
		{0, false, nil, ""}, // nothing to measure (development)
		{0, false, errors.New("read error"), "checking free memory"},
	} {
		in := &Installer{FreeMemory: func() (uint64, bool, error) { return tt.free, tt.ok, tt.err }}
		err := in.CheckMemory()
		if (err == nil) != (tt.want == "") || (err != nil && !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("free %d ok %v: got %v, want %q", tt.free, tt.ok, err, tt.want)
		}
		if tt.ok && tt.free < MinFreeMemory && !errors.Is(err, ErrLowMemory) {
			t.Errorf("free %d: %v is not ErrLowMemory", tt.free, err)
		}
	}
}
