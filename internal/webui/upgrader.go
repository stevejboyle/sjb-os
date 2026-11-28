package webui

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/stevejboyle/sjb-os/internal/ospkg"
	"github.com/stevejboyle/sjb-os/internal/upgrade"
)

// SystemdUpgrader verifies uploads in ngfwd and runs the install itself as
// `fwctl upgrade apply` in a transient systemd unit, so it survives ngfwd
// being restarted halfway through.
type SystemdUpgrader struct {
	Installer *upgrade.Installer
	Fwctl     string         // path to fwctl
	OS        *ospkg.Manager // nil: no OS package state
	// Confirming reports whether a commit awaits confirmation (nil: never).
	// Installs and rollbacks are refused while one does.
	Confirming func() bool
}

// Packages reports the OS package and reboot state.
func (u *SystemdUpgrader) Packages() *ospkg.Status {
	if u.OS == nil {
		return nil
	}
	st := u.OS.Report()
	return &st
}

const stagedName = "staged.upgrade"

func (u *SystemdUpgrader) staged() string {
	return filepath.Join(u.Installer.Root, upgrade.StateDir, "incoming", stagedName)
}

// Status reports the installed version and history.
func (u *SystemdUpgrader) Status() (upgrade.Status, error) { return u.Installer.Status() }

// Stage saves and verifies an uploaded bundle. Refused while an install or
// rollback is under way (the upload replaces the staged file).
func (u *SystemdUpgrader) Stage(r io.Reader) (*upgrade.Manifest, error) {
	if o, busy := u.Installer.Busy(); busy {
		return nil, fmt.Errorf("%w: %s", upgrade.ErrBusy, o)
	}
	path := u.staged()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	os.Remove(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("upload: %w", err)
	}
	keys, err := u.Installer.Keys()
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	b, err := upgrade.ReadFile(path, keys)
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	cur, err := u.Installer.CurrentVersion()
	if err == nil {
		err = upgrade.CheckVersion(b.Manifest, cur, false)
	}
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	return &b.Manifest, nil
}

// Start installs the uploaded bundle the admin checked: it reserves that
// exact file (SHA-256 and version) and has fwctl install only it.
func (u *SystemdUpgrader) Start(by string) error {
	path := u.staged()
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("no bundle uploaded")
	}
	sum := sha256.Sum256(data)
	keys, err := u.Installer.Keys()
	if err != nil {
		return err
	}
	b, err := upgrade.Read(bytes.NewReader(data), keys)
	if err != nil {
		return err
	}
	op := upgrade.Operation{Op: "upload-install", By: by, SHA256: hex.EncodeToString(sum[:]), Version: b.Manifest.Version, Path: path}
	if err := u.Installer.Reserve(op); err != nil {
		return err
	}
	if u.Confirming != nil && u.Confirming() {
		u.Installer.Release(op)
		return errPendingConfirmation
	}
	if err := u.run("apply", "-expect-sha256", op.SHA256, "-expect-version", op.Version, path); err != nil {
		u.Installer.Release(op)
		return err
	}
	return nil
}

var errPendingConfirmation = fmt.Errorf("%w: a commit is waiting for confirmation; confirm it (or let it roll back) first", upgrade.ErrBusy)

// Rollback runs `fwctl upgrade rollback`, reserved like an install.
func (u *SystemdUpgrader) Rollback(by string) error {
	st, err := u.Installer.Status()
	if err != nil {
		return err
	}
	if st.RollbackTo == "" {
		return fmt.Errorf("nothing to roll back to")
	}
	op := upgrade.Operation{Op: "rollback", By: by, Version: st.RollbackTo}
	if err := u.Installer.Reserve(op); err != nil {
		return err
	}
	if u.Confirming != nil && u.Confirming() {
		u.Installer.Release(op)
		return errPendingConfirmation
	}
	if err := u.run("rollback"); err != nil {
		u.Installer.Release(op)
		return err
	}
	return nil
}

func (u *SystemdUpgrader) run(args ...string) error {
	return upgrade.StartFwctl(u.Fwctl, args...)
}
