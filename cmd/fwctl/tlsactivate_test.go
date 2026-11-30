package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stevejboyle/sjb-os/internal/decrypt"
	"github.com/stevejboyle/sjb-os/internal/upgrade"
)

// fakeTLS is a system where tlsd runs as process pid until a restart, which
// starts newPID (0: it fails to start).
type fakeTLS struct {
	off     bool // decryption off in the config
	noAPI   bool // ngfwd doesn't answer
	state   string
	pid     int
	newPID  int
	newExe  string
	started time.Time
	runs    [][]string
	now     time.Time
}

func (f *fakeTLS) host() tlsHost {
	return tlsHost{
		state: func(unit string) string {
			if unit == loopUnit && f.state == "active" {
				return "active"
			}
			return f.state
		},
		intended: func() (bool, error) {
			if f.noAPI {
				return false, errors.New("ngfwd isn't answering")
			}
			return !f.off, nil
		},
		enabled: func(string) bool { return !f.off },
		mainPID: func(string) int { return f.pid },
		exe: func(pid int) string {
			if pid == f.newPID && f.newExe != "" {
				return f.newExe
			}
			return tlsdPath
		},
		run: func(args ...string) error {
			f.runs = append(f.runs, args)
			if args[0] == "restart" {
				if f.newPID == 0 {
					f.state = "failed"
					f.pid = 0
				} else {
					f.pid = f.newPID
					f.started = f.now
					f.state = "active"
				}
			}
			return nil
		},
		status: func() (decrypt.Status, error) {
			if f.state != "active" {
				return decrypt.Status{}, errors.New("tlsd isn't answering")
			}
			return decrypt.Status{Started: f.started}, nil
		},
		journal: func() string { return "tlsd: can't listen" },
		now:     func() time.Time { f.now = f.now.Add(time.Second); return f.now },
		sleep:   func(time.Duration) {},
		wait:    5 * time.Second,
		settle:  3 * time.Second,
	}
}

func TestActivateTLS(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	daemon, both := upgrade.TLSChange{Daemon: true}, upgrade.TLSChange{Daemon: true, Loop: true}
	for _, tc := range []struct {
		name     string
		f        fakeTLS
		c        upgrade.TLSChange
		wantRuns string
		wantErr  string
		wantMsg  string
	}{
		{"decryption off", fakeTLS{off: true, state: "inactive"}, daemon, "", "", "is off"},
		// Off in the config, whatever tlsd's state: left alone.
		{"decryption off, tlsd failed", fakeTLS{off: true, state: "failed"}, daemon, "", "", "is off"},
		// On in the config: a failed or stopped tlsd is a fault to repair,
		// not "decryption off".
		{"decryption on, tlsd failed, the replacement starts", fakeTLS{state: "failed", newPID: 11}, daemon, "restart sjb-tlsd.service", "", "process 11"},
		{"decryption on, tlsd failed, the replacement fails", fakeTLS{state: "failed"}, daemon, "restart sjb-tlsd.service", "tlsd is failed", ""},
		{"decryption on, tlsd stopped, the replacement fails", fakeTLS{state: "inactive"}, daemon, "restart sjb-tlsd.service", "tlsd is failed", ""},
		{"decryption on, tlsd starting", fakeTLS{state: "activating", pid: 10, newPID: 11}, daemon, "restart sjb-tlsd.service", "", "process 11"},
		{"intent unknown", fakeTLS{noAPI: true, state: "active", pid: 10, newPID: 11}, daemon, "", "can't tell whether", ""},
		{"new tlsd", fakeTLS{state: "active", pid: 10, newPID: 11}, daemon, "restart sjb-tlsd.service", "", "process 11"},
		{"new loop: loop first, then tlsd", fakeTLS{state: "active", pid: 10, newPID: 11}, both, "restart sjb-decrypt-net.service sjb-tlsd.service", "", "tlsd and its loop"},
		{"replacement fails to start", fakeTLS{state: "active", pid: 10}, daemon, "restart sjb-tlsd.service", "tlsd is failed", ""},
		{"old binary still running", fakeTLS{state: "active", pid: 10, newPID: 11, newExe: tlsdPath + " (deleted)"}, daemon, "restart sjb-tlsd.service", "not the installed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.f
			f.now, f.started = t0, t0.Add(-time.Hour)
			msg, err := f.host().activate(tc.c)
			var runs []string
			for _, r := range f.runs {
				runs = append(runs, strings.Join(r, " "))
			}
			if got := strings.Join(runs, "; "); got != tc.wantRuns {
				t.Errorf("ran %q, want %q", got, tc.wantRuns)
			}
			if tc.wantErr == "" && (err != nil || !strings.Contains(msg, tc.wantMsg)) {
				t.Fatalf("got %q, %v; want %q", msg, err, tc.wantMsg)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr) || (!f.noAPI && !strings.Contains(err.Error(), "can't listen"))) {
				t.Fatalf("got %q, %v; want an error with %q and tlsd's log", msg, err, tc.wantErr)
			}
		})
	}
}

// When the new ngfwd already restarted tlsd onto the installed binary, the
// installer checks it and doesn't restart it again.
func TestActivateTLSAfterNgfwdRestartedIt(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	f := fakeTLS{state: "active", pid: 11, newPID: 12, now: t0, started: t0.Add(2 * time.Second)}
	msg, err := f.host().activate(upgrade.TLSChange{Daemon: true, Since: t0})
	if err != nil || len(f.runs) != 0 || !strings.Contains(msg, "by ngfwd") {
		t.Fatalf("got %q %v, ran %v", msg, err, f.runs)
	}
	// Still on the replaced binary after the wait: the installer restarts it.
	f = fakeTLS{state: "active", pid: 11, newPID: 12, now: t0, started: t0.Add(-time.Hour), newExe: ""}
	h := f.host()
	exe := h.exe
	h.exe = func(pid int) string {
		if pid == 11 {
			return tlsdPath + " (deleted)"
		}
		return exe(pid)
	}
	if msg, err := h.activate(upgrade.TLSChange{Daemon: true, Since: t0}); err != nil || len(f.runs) != 1 || !strings.Contains(msg, "process 12") {
		t.Fatalf("got %q %v, ran %v", msg, err, f.runs)
	}
}

// A tlsd that answers but started before the restart is not the replacement.
func TestActivateTLSWantsFreshStatus(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	f := fakeTLS{state: "active", pid: 10, newPID: 11, now: t0}
	h := f.host()
	run := h.run
	h.run = func(args ...string) error { err := run(args...); f.started = t0.Add(-time.Hour); return err }
	if _, err := h.activate(upgrade.TLSChange{Daemon: true}); err == nil || !strings.Contains(err.Error(), "before the restart") {
		t.Fatalf("got %v", err)
	}
}

func TestQueueTLS(t *testing.T) {
	f := fakeTLS{off: true, state: "inactive"}
	if msg, err := f.host().queue(upgrade.TLSChange{Daemon: true}); err != nil || msg != "" || len(f.runs) != 0 {
		t.Fatalf("decryption off: %q %v %v", msg, err, f.runs)
	}
	// Enabled (decryption on) but failed: recovery queues the restart too.
	f = fakeTLS{state: "failed"}
	if msg, err := f.host().queue(upgrade.TLSChange{Daemon: true}); err != nil || msg == "" || len(f.runs) != 1 {
		t.Fatalf("enabled, failed: %q %v %v", msg, err, f.runs)
	}
	f = fakeTLS{state: "active", pid: 10, newPID: 11}
	if msg, err := f.host().queue(upgrade.TLSChange{Loop: true}); err != nil || msg == "" || strings.Join(f.runs[0], " ") != "--no-block restart sjb-decrypt-net.service sjb-tlsd.service" {
		t.Fatalf("got %q %v %v", msg, err, f.runs)
	}
}
