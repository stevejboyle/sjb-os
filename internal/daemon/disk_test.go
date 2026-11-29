package daemon

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stevejboyle/sjb-os/internal/accounts"
	"github.com/stevejboyle/sjb-os/internal/upgrade"
)

// fakeDiskRoot is /proc and /sys for a 20 GB disk whose root partition
// still ends at 8 GB.
func fakeDiskRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	w := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(s), 0o644)
	}
	w("proc/self/mountinfo", "25 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
	w("proc/meminfo", "SwapTotal: 0 kB\nSwapFree: 0 kB\n")
	w("sys/block/sda/size", "41943040\n")
	w("sys/block/sda/sda1/partition", "1\n")
	w("sys/block/sda/sda1/start", "262144\n")
	w("sys/block/sda/sda1/size", "16515039\n")
	os.MkdirAll(filepath.Join(root, "sys/class/block"), 0o755)
	os.Symlink("../../block/sda/sda1", filepath.Join(root, "sys/class/block/sda1"))
	return root
}

func TestGrowDisk(t *testing.T) {
	fx := setupUpdates(t, "")
	d := fx.d
	calls := 0
	d.SetDisk(fakeDiskRoot(t), func() ([]byte, error) {
		calls++
		return []byte("sjb-migrate: root filesystem grown to 20GB\nsjb-migrate: 1 GB swap file created (/var/swap)\n\n"), nil
	})
	st, err := d.DiskStatus()
	if err != nil || st.UnallocatedBytes < 11<<30 || st.Disk != "sda" {
		t.Fatalf("status %+v, %v", st, err)
	}
	r, err := d.GrowDisk(accounts.Root)
	if err != nil || calls != 1 || strings.Join(r.Log, "|") != "root filesystem grown to 20GB|1 GB swap file created (/var/swap)" {
		t.Fatalf("grow: %+v, %v", r, err)
	}

	// A failing grow reports what sjb-migrate said.
	d.SetDisk(fakeDiskRoot(t), func() ([]byte, error) {
		return []byte("sjb-migrate: couldn't grow the root partition: FAILED\n"), errors.New("exit status 1")
	})
	if _, err := d.GrowDisk(accounts.Root); err == nil || !strings.Contains(err.Error(), "FAILED") {
		t.Fatalf("failing grow: %v", err)
	}

	// Not while an install is reserved: sjb-migrate runs during upgrades.
	calls = 0
	d.SetDisk(fakeDiskRoot(t), func() ([]byte, error) { calls++; return nil, nil })
	in := &upgrade.Installer{Root: fx.root}
	if err := in.Reserve(upgrade.Operation{Op: "install", SHA256: "aa", Version: "0.9.18-r01", By: "ann"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GrowDisk(accounts.Root); !errors.Is(err, upgrade.ErrBusy) || HTTPStatus(err) != http.StatusConflict || calls != 0 {
		t.Fatalf("grow during an install: %v (calls %d)", err, calls)
	}
}
