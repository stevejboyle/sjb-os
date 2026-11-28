package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Operation coordination. Installs and rollbacks run in fwctl (in their
// own systemd unit, so they survive ngfwd restarting), while ngfwd starts
// them and keeps committing config. Two things say an operation is under
// way, both visible to every process:
//
//   - upgrade.lock, flocked by whichever process is installing or rolling
//     back (Apply, Rollback) for as long as it works;
//   - operation.json, a reservation written under that lock before the
//     work starts (ngfwd reserves the exact bundle an admin chose before
//     launching fwctl) and removed when it ends.
//
// While either holds, ngfwd refuses commits and other installs, and the
// update check leaves the staged bundles alone.

// OperationFile is the reservation, under StateDir.
const OperationFile = "operation.json"

// StaleReservation is how long a reservation stays valid with nothing
// holding the lock (fwctl not started, or gone): after that it is ignored
// and cleared.
const StaleReservation = 15 * time.Minute

// ErrBusy marks a refusal because an install or rollback is under way.
var ErrBusy = errors.New("an upgrade operation is in progress")

// Operation describes a reserved or running install or rollback.
type Operation struct {
	Op      string    `json:"op"` // install, upload-install, manual-install, rollback
	By      string    `json:"by"`
	Started time.Time `json:"started"`
	// The artifact an install was authorised for.
	SHA256  string `json:"sha256,omitempty"`
	Version string `json:"version,omitempty"`
	Path    string `json:"path,omitempty"`
}

// String says what is going on, for refusals.
func (o Operation) String() string {
	s := o.Op
	if o.Version != "" {
		s += " of SJB-OS " + o.Version
	}
	if o.By != "" {
		s += " by " + o.By
	}
	if !o.Started.IsZero() {
		s += " since " + o.Started.Local().Format("15:04:05")
	}
	return s
}

func (in *Installer) opPath() string { return in.p(filepath.Join(StateDir, OperationFile)) }

// tryLock takes upgrade.lock without waiting (ok false: someone holds it).
func (in *Installer) tryLock() (unlock func(), ok bool, err error) {
	dir := in.p(StateDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "upgrade.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, false, nil
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, true, nil
}

func (in *Installer) readOp() (*Operation, error) {
	b, err := os.ReadFile(in.opPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var o Operation
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, fmt.Errorf("%s: %w", in.opPath(), err)
	}
	return &o, nil
}

func (in *Installer) stale(o *Operation) bool {
	return o != nil && in.now().Sub(o.Started) > StaleReservation
}

// Busy reports the install or rollback under way, if any: one holding
// upgrade.lock, or a fresh reservation.
func (in *Installer) Busy() (*Operation, bool) {
	unlock, ok, err := in.tryLock()
	if err != nil {
		return &Operation{Op: "unknown (" + err.Error() + ")"}, true
	}
	o, rerr := in.readOp()
	if !ok {
		if o == nil {
			o = &Operation{Op: "an upgrade or rollback"}
		}
		return o, true
	}
	defer unlock()
	if rerr != nil {
		return &Operation{Op: "unknown (unreadable reservation: " + rerr.Error() + ")"}, true
	}
	if o != nil && !in.stale(o) {
		return o, true
	}
	return nil, false
}

// Reserve records op as the operation about to run, so nothing else
// starts meanwhile. It fails with ErrBusy if another one holds.
func (in *Installer) Reserve(op Operation) error {
	unlock, ok, err := in.tryLock()
	if err != nil {
		return err
	}
	if !ok {
		o, _ := in.readOp()
		if o == nil {
			o = &Operation{Op: "an upgrade or rollback"}
		}
		return fmt.Errorf("%w: %s", ErrBusy, o)
	}
	defer unlock()
	if o, err := in.readOp(); err != nil {
		return err
	} else if o != nil && !in.stale(o) {
		return fmt.Errorf("%w: %s", ErrBusy, o)
	}
	if op.Started.IsZero() {
		op.Started = in.now().UTC()
	}
	return writeJSON(in.opPath(), op)
}

// Release removes the reservation if it is still op's (same op and
// artifact). Callers hold no lock.
func (in *Installer) Release(op Operation) {
	unlock, ok, _ := in.tryLock()
	if !ok {
		return // the operation is running; it clears its own reservation
	}
	defer unlock()
	in.releaseLocked(op)
}

func (in *Installer) releaseLocked(op Operation) {
	if o, _ := in.readOp(); o != nil && o.Op == op.Op && o.SHA256 == op.SHA256 {
		os.Remove(in.opPath())
	}
}

// Reserved returns the current reservation (nil if none or stale).
func (in *Installer) Reserved() *Operation {
	o, err := in.readOp()
	if err != nil || in.stale(o) {
		return nil
	}
	return o
}

// RecoverReservation clears a reservation nothing is acting on: the lock
// is free and running() (is the sjb-upgrade unit active?) says no. ngfwd
// calls it at start. It returns the cleared reservation, if any.
func (in *Installer) RecoverReservation(running func() bool) *Operation {
	unlock, ok, _ := in.tryLock()
	if !ok {
		return nil
	}
	defer unlock()
	o, err := in.readOp()
	if err != nil {
		os.Remove(in.opPath())
		return &Operation{Op: "unreadable reservation"}
	}
	if o == nil || (running != nil && running()) {
		return nil
	}
	os.Remove(in.opPath())
	return o
}

// ReadExpected reads a bundle file once, checks it is the artifact an
// admin authorised (its SHA-256, and the version it carries), and verifies
// its signature from those same bytes: what is checked is what installs.
func (in *Installer) ReadExpected(path, wantSHA, wantVersion string) (*Bundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); wantSHA != "" && got != wantSHA {
		return nil, fmt.Errorf("%w: %s is not the authorised bundle (SHA-256 %s, want %s)", ErrInvalid, path, got[:16], wantSHA[:min(16, len(wantSHA))])
	}
	keys, err := in.Keys()
	if err != nil {
		return nil, err
	}
	b, err := readBytes(data, keys)
	if err != nil {
		return nil, err
	}
	if wantVersion != "" && b.Manifest.Version != wantVersion {
		return nil, fmt.Errorf("%w: %s is SJB-OS %s, the authorised install was %s", ErrInvalid, path, b.Manifest.Version, wantVersion)
	}
	return b, nil
}
