package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// The recovery journal records how far the last install or rollback got,
// synced at every step, so a power cut or crash part-way is noticed at the
// next start (fwctl upgrade recover, run before ngfwd) and finished or
// undone deterministically. Debian package operations aren't transactional:
// the journal makes their state explicit, it can't make them atomic.

// JournalFile is the journal, under StateDir.
const JournalFile = "upgrade-journal.json"

// Phases, in the order an operation goes through them.
const (
	// Upgrade.
	PhasePrepare        = "prepare"         // started, nothing changed yet
	PhaseFilesBackedUp  = "files-backed-up" // backup complete and checked
	PhaseFilesInstalled = "files-installed" // new files in place
	PhaseActivated      = "activated"       // ngfwd healthy on the new files
	PhasePackages       = "packages"        // OS packages installing (sjb-packages)
	PhaseDone           = "done"            // files and packages in place
	// Rollback (and the undo of a failed upgrade).
	PhaseRollbackStarted  = "rollback-started"
	PhasePackagesRestored = "packages-restored"
	PhaseFilesRestored    = "files-restored"
	PhaseRolledBack       = "rolled-back"
	// Either.
	PhaseRecoveryRequired = "recovery-required" // stopped where it can't be resumed safely
)

// Journal is the state of the last operation.
type Journal struct {
	Op      string    `json:"op"` // upgrade or rollback
	From    string    `json:"from"`
	To      string    `json:"to"`
	Phase   string    `json:"phase"`
	Updated time.Time `json:"updated"`
	// Reason says why recovery is required, or what the last failure was.
	Reason string `json:"reason,omitempty"`
	// Interrupted is set when recovery found the operation cut short.
	Interrupted bool `json:"interrupted,omitempty"`
}

// Finished reports whether the operation reached an end state.
func (j *Journal) Finished() bool {
	return j == nil || j.Phase == PhaseDone || j.Phase == PhaseRolledBack
}

func (in *Installer) journalPath() string { return in.p(filepath.Join(StateDir, JournalFile)) }

// ReadJournal returns the journal (nil if there is none).
func (in *Installer) ReadJournal() (*Journal, error) {
	b, err := os.ReadFile(in.journalPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j Journal
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("%s: %w", in.journalPath(), err)
	}
	return &j, nil
}

// journal records a phase, synced (writeAtomic syncs file and directory).
func (in *Installer) journal(j Journal) error {
	j.Updated = in.now().UTC()
	b, _ := json.MarshalIndent(j, "", "  ")
	if err := writeAtomic(in.journalPath(), append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("recording upgrade phase %s: %w", j.Phase, err)
	}
	return nil
}

// journalLock serialises read-modify-write updates of the journal between
// processes: the OS package step (sjb-packages, started when ngfwd starts)
// can run while Apply is still activating, and neither may overwrite the
// other's newer phase. It is held only for the update, never across a
// step, so it can't deadlock with the upgrade lock.
func (in *Installer) journalLock() (func(), error) {
	dir := in.p(StateDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "upgrade-journal.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// SetJournalPhase moves the current operation to phase (the OS package
// step, run by fwctl packages install, calls it). It does nothing when
// there is no unfinished upgrade to the installed version.
func (in *Installer) SetJournalPhase(phase, reason string) error {
	unlock, err := in.journalLock()
	if err != nil {
		return err
	}
	defer unlock()
	j, err := in.ReadJournal()
	if err != nil || j == nil || j.Op != "upgrade" || j.Finished() {
		return err
	}
	if cur, _ := in.CurrentVersion(); cur != j.To {
		return nil
	}
	j.Phase, j.Reason = phase, reason
	return in.journal(*j)
}

// markActivated records that ngfwd is healthy on the new files, unless the
// OS package step already moved the journal on (it starts with ngfwd, so
// it can finish or fail before Apply gets here): its phase is newer and is
// kept.
func (in *Installer) markActivated(jr Journal) error {
	unlock, err := in.journalLock()
	if err != nil {
		return err
	}
	defer unlock()
	if cur, err := in.ReadJournal(); err == nil && cur != nil && cur.Op == jr.Op && cur.To == jr.To &&
		(cur.Phase == PhasePackages || cur.Phase == PhaseDone || cur.Phase == PhaseRecoveryRequired) {
		return nil
	}
	return in.journal(jr)
}

// State summarises the journal for status: "" (nothing unfinished),
// "packages-pending", "recovery-required" or "in-progress".
func (j *Journal) State() string {
	switch {
	case j.Finished():
		return ""
	case j.Phase == PhaseRecoveryRequired:
		return "recovery-required"
	case j.Op == "upgrade" && (j.Phase == PhaseActivated || j.Phase == PhasePackages):
		return "packages-pending"
	}
	return "in-progress"
}

// Recover finishes or undoes an install or rollback a crash or power cut
// cut short. It runs before ngfwd starts (ngfwd.service ExecStartPre), so
// it never starts ngfwd itself: it puts files and packages in a consistent
// state and ngfwd starts on them. It does nothing while another process
// holds the upgrade lock (an operation still running). It returns what it
// did ("" for nothing).
func (in *Installer) Recover() (string, error) {
	unlock, ok, err := in.tryLock()
	if err != nil {
		return "", err
	}
	if !ok {
		return "", nil
	}
	defer unlock()
	// Unpacked files from an install that never finished: no install runs
	// while we hold the lock, and none resumes from them.
	in.removeStaging()
	j, err := in.ReadJournal()
	if err != nil {
		return "", fmt.Errorf("the upgrade journal is unreadable (%v): check show version, then fwctl upgrade rollback if the software is mixed", err)
	}
	if j == nil || j.Finished() || j.Phase == PhaseRecoveryRequired {
		return "", nil
	}
	ev := in.lastInProgress()
	finish := func(result string, cause error) {
		if ev >= 0 {
			in.finish(ev, result, cause)
		}
	}
	jr := *j
	jr.Interrupted = true
	switch {
	case j.Op == "upgrade" && j.Phase == PhasePrepare:
		// Nothing was replaced yet.
		jr.Phase, jr.Reason = PhaseRolledBack, "interrupted before anything changed"
		in.journal(jr)
		finish("failed", fmt.Errorf("upgrade to %s interrupted before anything changed", j.To))
		return fmt.Sprintf("the upgrade to %s was interrupted before anything changed; %s stays", j.To, j.From), nil

	case j.Op == "upgrade" && (j.Phase == PhaseFilesBackedUp || j.Phase == PhaseFilesInstalled):
		// Files may be part old, part new: put the backup back. No OS
		// package had been touched yet (they install after activation).
		bdir := in.p(filepath.Join(StateDir, "releases", j.From))
		_, tls, err := in.restore(bdir)
		if err != nil {
			jr.Phase, jr.Reason = PhaseRecoveryRequired, fmt.Sprintf("the upgrade to %s was interrupted with files part replaced, and restoring %s failed: %v", j.To, j.From, err)
			in.journal(jr)
			finish("failed", errors.New(jr.Reason))
			return "", errors.New(jr.Reason)
		}
		jr.Op, jr.From, jr.To, jr.Phase = "rollback", j.To, j.From, PhaseRolledBack
		jr.Reason = "the upgrade was interrupted part way; the previous version's files were put back"
		in.journal(jr)
		finish("restored", fmt.Errorf("upgrade to %s interrupted; %s restored", j.To, j.From))
		return fmt.Sprintf("the upgrade to %s was interrupted with files part replaced; %s's files were put back", j.To, j.From) + in.queueTLS(tls), nil

	case j.Op == "upgrade":
		// Activated: the files are in; the OS package step resumes on its
		// own (sjb-migrate starts it at every ngfwd start).
		return fmt.Sprintf("the upgrade to %s is in place; its OS packages are still to finish (they resume now)", j.To), nil

	case j.Op == "rollback":
		// Resume where it stopped: packages (idempotent), files, config.
		bdir := in.p(filepath.Join(StateDir, "releases", j.To))
		if in.RestorePackages != nil && j.Phase == PhaseRollbackStarted {
			if _, err := in.RestorePackages(bdir); err != nil {
				jr.Phase, jr.Reason = PhaseRecoveryRequired, fmt.Sprintf("an interrupted rollback to %s couldn't restore the OS packages: %v", j.To, err)
				in.journal(jr)
				finish("failed", errors.New(jr.Reason))
				return "", errors.New(jr.Reason)
			}
		}
		if in.BeforeRollback != nil {
			if err := in.BeforeRollback(); err != nil { // idempotent (sjb-migrate undo)
				jr.Phase, jr.Reason = PhaseRecoveryRequired, fmt.Sprintf("an interrupted rollback to %s couldn't undo the newer version's system changes: %v", j.To, err)
				in.journal(jr)
				finish("failed", errors.New(jr.Reason))
				return "", errors.New(jr.Reason)
			}
		}
		_, tls, err := in.restore(bdir)
		if err != nil {
			jr.Phase, jr.Reason = PhaseRecoveryRequired, fmt.Sprintf("an interrupted rollback to %s couldn't restore the files: %v", j.To, err)
			in.journal(jr)
			finish("failed", errors.New(jr.Reason))
			return "", errors.New(jr.Reason)
		}
		if st, err := in.loadState(); err == nil && st.RollbackTo == j.To {
			if _, err := in.restoreConfig(bdir, st, j.From); err != nil {
				jr.Phase, jr.Reason = PhaseRecoveryRequired, fmt.Sprintf("an interrupted rollback to %s restored the software but not the config: %v", j.To, err)
				in.journal(jr)
				finish("failed", errors.New(jr.Reason))
				return "", errors.New(jr.Reason)
			}
			in.setRollback("")
		}
		jr.Phase = PhaseRolledBack
		in.journal(jr)
		finish("ok", nil)
		return fmt.Sprintf("an interrupted rollback to %s was finished", j.To) + in.queueTLS(tls), nil
	}
	return "", nil
}

// queueTLS asks for a restart of the TLS components a recovery changed
// (recovery runs before ngfwd starts and can't wait for them), and says so.
func (in *Installer) queueTLS(c TLSChange) string {
	if !c.Any() {
		return ""
	}
	a, ok := in.Sys.(TLSActivator)
	if !ok {
		return ""
	}
	msg, err := a.QueueTLS(c)
	if err != nil {
		return "; restarting TLS decryption failed (" + err.Error() + "): turn decryption off and on, or reboot"
	}
	if msg == "" {
		return ""
	}
	return "; " + msg
}

// lastInProgress is the index of the last history event still marked
// in-progress (-1: none).
func (in *Installer) lastInProgress() int {
	st, err := in.loadState()
	if err != nil {
		return -1
	}
	for i := len(st.History) - 1; i >= 0; i-- {
		if st.History[i].Result == "in-progress" {
			return i
		}
	}
	return -1
}
