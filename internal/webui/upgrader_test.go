package webui

import (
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
