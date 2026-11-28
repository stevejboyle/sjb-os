package webui

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stevejboyle/sjb-os/internal/upgrade"
)

// An upload while an online install is reserved is refused (it would
// replace the staged file), and so is installing or rolling back.
func TestUploadRacingInstall(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, upgrade.VersionFile), []byte("0.9.17-r01\n"), 0o644)
	os.MkdirAll(filepath.Join(root, upgrade.StateDir), 0o755)
	os.WriteFile(filepath.Join(root, upgrade.StateDir, "upgrades.json"), []byte(`{"rollback_to":"0.9.16-r01","history":[]}`), 0o644)
	in := &upgrade.Installer{Root: root}
	u := &SystemdUpgrader{Installer: in, Fwctl: "/nonexistent/fwctl"}
	if err := in.Reserve(upgrade.Operation{Op: "install", SHA256: "aa", Version: "0.9.17-r02", By: "ann"}); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Stage(strings.NewReader("bundle")); !errors.Is(err, upgrade.ErrBusy) {
		t.Errorf("upload during an install: %v", err)
	}
	if _, err := os.Stat(u.staged()); err == nil {
		t.Error("the refused upload was written")
	}
	if err := u.Rollback("bob"); !errors.Is(err, upgrade.ErrBusy) {
		t.Error("rollback during an install")
	}
}

// Installing an upload on a box short of memory is refused before it is
// reserved, with a message that says what to do.
func TestStartRefusesWhenMemoryIsShort(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, upgrade.VersionFile), []byte("0.9.17-r02\n"), 0o644)
	pub, priv, _ := ed25519.GenerateKey(nil)
	os.MkdirAll(filepath.Join(root, upgrade.KeysDir), 0o755)
	os.WriteFile(filepath.Join(root, upgrade.KeysDir, "test.pub"), []byte(upgrade.FormatPublicKey(pub, "test")), 0o644)
	src := t.TempDir()
	os.MkdirAll(filepath.Join(src, "usr/local/sbin"), 0o755)
	os.WriteFile(filepath.Join(src, "usr/local/sbin/ngfwd"), []byte("ngfwd"), 0o755)
	in := &upgrade.Installer{Root: root, FreeMemory: func() (uint64, bool, error) { return 64 << 20, true, nil }}
	u := &SystemdUpgrader{Installer: in, Fwctl: "/nonexistent/fwctl"}
	os.MkdirAll(filepath.Dir(u.staged()), 0o755)
	f, _ := os.Create(u.staged())
	if _, err := upgrade.Build(f, src, "0.9.17-r03", "", priv); err != nil {
		t.Fatal(err)
	}
	f.Close()
	err := u.Start("ann")
	if !errors.Is(err, upgrade.ErrLowMemory) || !strings.Contains(err.Error(), "reboot the appliance") {
		t.Fatalf("got %v", err)
	}
	if in.Reserved() != nil {
		t.Error("a refused install left a reservation")
	}
}
