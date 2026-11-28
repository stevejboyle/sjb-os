package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReserveAndBusy(t *testing.T) {
	in, _ := installed(t)
	if o, busy := in.Busy(); busy {
		t.Fatalf("busy with nothing running: %v", o)
	}
	install := Operation{Op: "install", By: "ann", SHA256: "aa", Version: "0.3.2"}
	if err := in.Reserve(install); err != nil {
		t.Fatal(err)
	}
	if o, busy := in.Busy(); !busy || o.Op != "install" || o.By != "ann" {
		t.Errorf("Busy after a reservation: %v %v", o, busy)
	}
	// A second install, a rollback: both refused while it holds.
	for _, op := range []Operation{{Op: "install", SHA256: "bb"}, {Op: "rollback"}, {Op: "upload-install"}} {
		if err := in.Reserve(op); !errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), "install of SJB-OS 0.3.2 by ann") {
			t.Errorf("%s while an install is reserved: %v", op.Op, err)
		}
	}
	// Release only removes its own reservation.
	in.Release(Operation{Op: "install", SHA256: "bb"})
	if _, busy := in.Busy(); !busy {
		t.Error("another operation's release removed the reservation")
	}
	in.Release(install)
	if o, busy := in.Busy(); busy {
		t.Errorf("busy after release: %v", o)
	}
}

// Another process holding upgrade.lock (fwctl installing) makes everyone
// else wait, with or without a reservation file.
func TestBusyWhileLockHeld(t *testing.T) {
	in, _ := installed(t)
	unlock, err := in.lock() // what a running Apply holds
	if err != nil {
		t.Fatal(err)
	}
	if o, busy := in.Busy(); !busy || o.Op != "an upgrade or rollback" {
		t.Errorf("lock held: %v %v", o, busy)
	}
	if err := in.Reserve(Operation{Op: "rollback"}); !errors.Is(err, ErrBusy) {
		t.Errorf("reserve while the lock is held: %v", err)
	}
	unlock()
	if _, busy := in.Busy(); busy {
		t.Error("busy after unlock")
	}
}

func TestStaleAndRecoveredReservations(t *testing.T) {
	in, _ := installed(t)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	in.Now = func() time.Time { return now }
	if err := in.Reserve(Operation{Op: "install", SHA256: "aa"}); err != nil {
		t.Fatal(err)
	}
	// ngfwd restarts while the sjb-upgrade unit still runs: kept.
	if o := in.RecoverReservation(func() bool { return true }); o != nil {
		t.Errorf("cleared while the unit runs: %v", o)
	}
	// Nothing acting on it: cleared.
	if o := in.RecoverReservation(func() bool { return false }); o == nil || o.SHA256 != "aa" {
		t.Errorf("not cleared: %v", o)
	}
	if _, busy := in.Busy(); busy {
		t.Error("busy after recovery")
	}
	// A reservation nobody acted on for StaleReservation stops counting.
	in.Reserve(Operation{Op: "install", SHA256: "bb"})
	now = now.Add(StaleReservation + time.Minute)
	if o, busy := in.Busy(); busy {
		t.Errorf("stale reservation still busy: %v", o)
	}
	// A damaged reservation file is reported, never ignored.
	os.WriteFile(in.opPath(), []byte("{"), 0o644)
	if o, busy := in.Busy(); !busy || !strings.Contains(o.Op, "unreadable") {
		t.Errorf("damaged reservation: %v %v", o, busy)
	}
}

// Apply and Rollback end their reservation, whatever the outcome.
func TestApplyClearsReservation(t *testing.T) {
	in, _ := installed(t)
	priv, keys := key(t)
	writeKeys(t, in, keys)
	data := build(t, priv, "0.3.2", map[string]string{"usr/local/sbin/ngfwd": "ngfwd 0.3.2", "etc/ngfw-version": "0.3.2\n"})
	p := filepath.Join(t.TempDir(), "b.upgrade")
	os.WriteFile(p, data, 0o644)
	sum := sha256.Sum256(data)
	op := Operation{Op: "install", SHA256: hex.EncodeToString(sum[:]), Version: "0.3.2", Path: p}
	if err := in.Reserve(op); err != nil {
		t.Fatal(err)
	}
	b, err := in.ReadExpected(p, op.SHA256, op.Version)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Apply(b, false); err != nil {
		t.Fatal(err)
	}
	if in.Reserved() != nil {
		t.Error("the reservation outlived the install")
	}
}

// fwctl installs only the authorised artifact: its hash and its version,
// with the signature checked on the bytes that install.
func TestReadExpected(t *testing.T) {
	in, _ := installed(t)
	priv, keys := key(t)
	writeKeys(t, in, keys)
	data := build(t, priv, "0.3.2", map[string]string{"usr/local/sbin/ngfwd": "x"})
	p := filepath.Join(t.TempDir(), "b.upgrade")
	os.WriteFile(p, data, 0o644)
	sum := sha256.Sum256(data)
	good := hex.EncodeToString(sum[:])
	if _, err := in.ReadExpected(p, good, "0.3.2"); err != nil {
		t.Fatalf("the authorised bundle: %v", err)
	}
	if _, err := in.ReadExpected(p, strings.Repeat("0", 64), "0.3.2"); !errors.Is(err, ErrInvalid) {
		t.Errorf("another hash: %v", err)
	}
	if _, err := in.ReadExpected(p, good, "0.3.3"); !errors.Is(err, ErrInvalid) {
		t.Errorf("another version: %v", err)
	}
	// Replaced after it was authorised (same name, other content).
	other := build(t, priv, "0.3.2", map[string]string{"usr/local/sbin/ngfwd": "y"})
	os.WriteFile(p, other, 0o644)
	if _, err := in.ReadExpected(p, good, "0.3.2"); !errors.Is(err, ErrInvalid) {
		t.Errorf("replaced file: %v", err)
	}
	// Signed by a key the appliance doesn't trust, even with a matching hash.
	stranger, _ := key(t)
	bad := build(t, stranger, "0.3.2", map[string]string{"usr/local/sbin/ngfwd": "z"})
	os.WriteFile(p, bad, 0o644)
	bs := sha256.Sum256(bad)
	if _, err := in.ReadExpected(p, hex.EncodeToString(bs[:]), "0.3.2"); !errors.Is(err, ErrInvalid) {
		t.Errorf("untrusted signer: %v", err)
	}
}

func writeKeys(t *testing.T, in *Installer, keys []PublicKey) {
	t.Helper()
	dir := in.p(KeysDir)
	os.MkdirAll(dir, 0o755)
	if err := os.WriteFile(filepath.Join(dir, "test.pub"), []byte(FormatPublicKey(keys[0].Key, keys[0].Name)), 0o644); err != nil {
		t.Fatal(err)
	}
}
