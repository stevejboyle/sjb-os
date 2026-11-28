package upgrade

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func phase(t *testing.T, in *Installer) *Journal {
	t.Helper()
	j, err := in.ReadJournal()
	if err != nil || j == nil {
		t.Fatalf("journal: %v %v", j, err)
	}
	return j
}

// A failed upgrade puts the OS packages back before the files, and the
// files before ngfwd starts again.
func TestFailedUpgradeOrder(t *testing.T) {
	priv, keys := key(t)
	in, sys := installed(t)
	var order []string
	calls := 0
	sys.healthy = func() error {
		calls++
		if calls == 1 {
			return errors.New("ngfwd exited")
		}
		order = append(order, "activate:"+read(t, in, "usr/local/sbin/ngfwd"))
		return nil
	}
	in.RestorePackages = func(string) (string, error) {
		order = append(order, "packages:"+read(t, in, "usr/local/sbin/ngfwd"))
		return "", nil
	}
	b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", v031)), keys)
	if err := in.Apply(b, false); err == nil || !strings.Contains(err.Error(), "previous version restored") {
		t.Fatalf("got %v", err)
	}
	if strings.Join(order, " ") != "packages:ngfwd 0.3.1 activate:ngfwd 0.3.0" {
		t.Errorf("order %v: want packages (new files still in place, ngfwd not restarted), then files, then ngfwd", order)
	}
	if j := phase(t, in); j.Op != "rollback" || j.Phase != PhaseRolledBack || j.To != "0.3.0" {
		t.Errorf("journal %+v", j)
	}
}

// A failure while undoing a failed upgrade is recovery-required, with why.
func TestFailedUndoIsRecoveryRequired(t *testing.T) {
	priv, keys := key(t)
	in, sys := installed(t)
	sys.healthy = func() error { return errors.New("ngfwd exited") }
	in.RestorePackages = func(string) (string, error) { return "", errors.New("dpkg: injected") }
	b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", v031)), keys)
	if err := in.Apply(b, false); err == nil || !strings.Contains(err.Error(), "restoring the previous version also failed") {
		t.Fatalf("got %v", err)
	}
	j := phase(t, in)
	if j.Phase != PhaseRecoveryRequired || !strings.Contains(j.Reason, "dpkg: injected") {
		t.Errorf("journal %+v", j)
	}
	if st, _ := in.Status(); st.State != "recovery-required" {
		t.Errorf("status state %q", st.State)
	}
	// Recovery at start leaves a recovery-required state alone: it needs
	// an admin.
	if msg, err := in.Recover(); msg != "" || err != nil {
		t.Errorf("recover touched recovery-required: %q %v", msg, err)
	}
}

// A successful upgrade is "activated" (packages pending) until the
// package step finishes; then done.
func TestUpgradePendingUntilPackages(t *testing.T) {
	priv, keys := key(t)
	in, _ := installed(t)
	in.RestorePackages = func(string) (string, error) { return "", nil }
	b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", v031)), keys)
	if err := in.Apply(b, false); err != nil {
		t.Fatal(err)
	}
	if st, _ := in.Status(); st.State != "packages-pending" {
		t.Errorf("after the files: %q", st.State)
	}
	in.SetJournalPhase(PhasePackages, "")
	in.SetJournalPhase(PhaseRecoveryRequired, "OS packages failed")
	if st, _ := in.Status(); st.State != "recovery-required" {
		t.Errorf("packages failed: %q", st.State)
	}
	in.SetJournalPhase(PhaseDone, "") // the retry at the next start worked
	if st, _ := in.Status(); st.State != "" {
		t.Errorf("complete: %q", st.State)
	}
}

// The OS package step starts with ngfwd, so it can fail (or finish) while
// Apply is still checking ngfwd's health: its newer phase must survive
// Apply recording the activation.
func TestPackageStepDuringActivation(t *testing.T) {
	for _, want := range []string{PhaseRecoveryRequired, PhaseDone} {
		priv, keys := key(t)
		in, sys := installed(t)
		in.RestorePackages = func(string) (string, error) { return "", nil }
		sys.healthy = func() error {
			pkg := &Installer{Root: in.Root} // another process: fwctl packages install
			return pkg.SetJournalPhase(want, "dpkg failed")
		}
		b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", v031)), keys)
		if err := in.Apply(b, false); err != nil {
			t.Fatal(err)
		}
		if j := phase(t, in); j.Phase != want {
			t.Errorf("package step said %s during activation; the journal says %s", want, j.Phase)
		}
	}
}

// Interrupted at each phase, then started again: Recover puts things in a
// consistent state, and running it twice changes nothing more.
func TestRecoverAtEachPhase(t *testing.T) {
	for _, tc := range []struct {
		op, phase, wantFile, wantPhase string
		pkgs                           int
	}{
		{"upgrade", PhasePrepare, "ngfwd 0.3.0", PhaseRolledBack, 0},
		{"upgrade", PhaseFilesBackedUp, "ngfwd 0.3.0", PhaseRolledBack, 0},
		{"upgrade", PhaseFilesInstalled, "ngfwd 0.3.0", PhaseRolledBack, 0},
		{"upgrade", PhaseActivated, "ngfwd 0.3.1", PhaseActivated, 0},
		{"upgrade", PhasePackages, "ngfwd 0.3.1", PhasePackages, 0},
		{"rollback", PhaseRollbackStarted, "ngfwd 0.3.0", PhaseRolledBack, 1},
		{"rollback", PhasePackagesRestored, "ngfwd 0.3.0", PhaseRolledBack, 0},
		{"rollback", PhaseFilesRestored, "ngfwd 0.3.0", PhaseRolledBack, 0},
	} {
		t.Run(tc.op+"/"+tc.phase, func(t *testing.T) {
			priv, keys := key(t)
			in, _ := installed(t)
			pkgs := 0
			in.RestorePackages = func(string) (string, error) { pkgs++; return "", nil }
			b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", v031)), keys)
			if err := in.Apply(b, false); err != nil {
				t.Fatal(err)
			}
			// What the files were when the crash came: at prepare and
			// backed-up, still the old version; at files-installed, part new.
			switch tc.phase {
			case PhasePrepare, PhaseFilesBackedUp:
				os.WriteFile(in.p("usr/local/sbin/ngfwd"), []byte("ngfwd 0.3.0"), 0o755)
			case PhaseFilesInstalled:
				os.WriteFile(in.p("usr/local/sbin/fwctl"), []byte("fwctl 0.3.0"), 0o755) // half done
			}
			from, to := "0.3.0", "0.3.1"
			if tc.op == "rollback" {
				from, to = to, from
			}
			in.journal(Journal{Op: tc.op, From: from, To: to, Phase: tc.phase})
			in.begin(tc.op, from, to) // the in-progress history event
			msg, err := in.Recover()
			if err != nil {
				t.Fatalf("recover: %v", err)
			}
			if got := read(t, in, "usr/local/sbin/ngfwd"); got != tc.wantFile {
				t.Errorf("ngfwd is %q, want %q (%s)", got, tc.wantFile, msg)
			}
			if j := phase(t, in); j.Phase != tc.wantPhase {
				t.Errorf("phase %s, want %s", j.Phase, tc.wantPhase)
			}
			if pkgs != tc.pkgs {
				t.Errorf("packages restored %d times, want %d", pkgs, tc.pkgs)
			}
			// Idempotent: a second start does nothing more.
			before := read(t, in, "usr/local/sbin/ngfwd")
			in.Recover()
			if read(t, in, "usr/local/sbin/ngfwd") != before || pkgs != tc.pkgs {
				t.Error("a second recovery changed things")
			}
			if st, _ := in.Status(); st.InProgress && tc.wantPhase == PhaseRolledBack {
				t.Error("the interrupted history event is still in progress")
			}
		})
	}
}

// Recovery never runs while an operation holds the lock.
func TestRecoverWaitsForRunningOperation(t *testing.T) {
	in, _ := installed(t)
	in.journal(Journal{Op: "upgrade", From: "0.3.0", To: "0.3.1", Phase: PhaseFilesInstalled})
	unlock, _ := in.lock()
	if msg, err := in.Recover(); msg != "" || err != nil {
		t.Errorf("recovered under a running operation: %q %v", msg, err)
	}
	unlock()
}

// A rollback whose package restore fails stops before the files, marked
// recovery-required; a recovery after it finishes the job.
func TestFailedRollbackThenRecovery(t *testing.T) {
	priv, keys := key(t)
	in, _ := installed(t)
	in.RestorePackages = func(string) (string, error) { return "", nil }
	b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", v031)), keys)
	if err := in.Apply(b, false); err != nil {
		t.Fatal(err)
	}
	in.RestorePackages = func(string) (string, error) { return "", errors.New("dpkg: injected") }
	if _, err := in.Rollback(); err == nil || !strings.Contains(err.Error(), "some may already be at the earlier versions") {
		t.Fatalf("rollback: %v", err)
	}
	if read(t, in, "usr/local/sbin/ngfwd") != "ngfwd 0.3.1" {
		t.Error("files changed although packages failed")
	}
	if j := phase(t, in); j.Phase != PhaseRecoveryRequired {
		t.Errorf("journal %+v", j)
	}
	// The admin fixes dpkg and rolls back again: complete.
	in.RestorePackages = func(string) (string, error) { return "", nil }
	if _, err := in.Rollback(); err != nil {
		t.Fatal(err)
	}
	if read(t, in, "usr/local/sbin/ngfwd") != "ngfwd 0.3.0" || phase(t, in).Phase != PhaseRolledBack {
		t.Error("second rollback didn't complete")
	}
	// And another upgrade afterwards works.
	if err := in.Apply(b, false); err != nil {
		t.Fatalf("upgrade after recovery: %v", err)
	}
	if read(t, in, "usr/local/sbin/ngfwd") != "ngfwd 0.3.1" {
		t.Error("upgrade after recovery didn't install")
	}
}

// The backup is checked before anything is replaced.
func TestIncompleteBackupStopsUpgrade(t *testing.T) {
	in, _ := installed(t)
	bk := backup{Files: []backupEntry{{Path: "usr/local/sbin/ngfwd", Existed: true}}}
	bdir := t.TempDir()
	os.MkdirAll(filepath.Join(bdir, "files/usr/local/sbin"), 0o755)
	os.WriteFile(filepath.Join(bdir, "files/usr/local/sbin/ngfwd"), []byte("ngf"), 0o755) // truncated
	if err := checkBackup(bdir, bk, in); err == nil {
		t.Error("a truncated backup passed")
	}
}
