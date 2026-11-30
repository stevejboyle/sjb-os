package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/stevejboyle/sjb-os/internal/decrypt"
	"github.com/stevejboyle/sjb-os/internal/upgrade"
)

// Activating changed TLS decryption components after an install, rollback
// or recovery: an ngfwd restart leaves tlsd (and its loop) running the old
// code, so the upgrade restarts them itself, and only when they changed.

const (
	tlsdUnit = decrypt.Unit // sjb-tlsd.service
	loopUnit = "sjb-decrypt-net.service"
	tlsdPath = "/usr/local/sbin/tlsd"
)

// tlsHost is what activation needs from the system; tests fake it.
type tlsHost struct {
	state   func(unit string) string // systemctl is-active output
	mainPID func(unit string) int
	exe     func(pid int) string // /proc/PID/exe target
	run     func(args ...string) error
	status  func() (decrypt.Status, error)
	journal func() string
	now     func() time.Time
	sleep   func(time.Duration)
	wait    time.Duration // for the replacement after a restart
	settle  time.Duration // for ngfwd's own restart of a stale tlsd
}

func realTLSHost() tlsHost {
	return tlsHost{
		state: func(unit string) string {
			out, _ := exec.Command("systemctl", "is-active", unit).Output()
			return strings.TrimSpace(string(out))
		},
		mainPID: func(unit string) int {
			out, _ := exec.Command("systemctl", "show", "-p", "MainPID", "--value", unit).Output()
			n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
			return n
		},
		exe: func(pid int) string {
			t, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
			return t
		},
		run:    systemctl,
		status: decrypt.Exec{}.Status,
		journal: func() string {
			out, _ := exec.Command("journalctl", "-u", tlsdUnit, "-n", "5", "--no-pager", "-o", "cat").Output()
			return strings.TrimSpace(string(out))
		},
		now:    time.Now,
		sleep:  time.Sleep,
		wait:   30 * time.Second,
		settle: 10 * time.Second,
	}
}

func running(state string) bool {
	return state == "active" || state == "activating" || state == "reloading"
}

// units is what restarts for a change: tlsd, and the loop before it when the
// loop changed (tlsd is bound to the loop, so restarting both in one call
// stops tlsd first and starts the loop first).
func (c tlsChangeUnits) list() []string {
	if c.Loop {
		return []string{loopUnit, tlsdUnit}
	}
	return []string{tlsdUnit}
}

type tlsChangeUnits upgrade.TLSChange

func (h tlsHost) activate(c upgrade.TLSChange) (string, error) {
	if !running(h.state(tlsdUnit)) {
		return "TLS decryption isn't running: tlsd starts on the new version when it is turned on", nil
	}
	// The new ngfwd restarts a tlsd left on a replaced binary when it
	// starts; when only tlsd changed, give that a moment rather than
	// restarting it twice.
	if !c.Loop && !c.Since.IsZero() {
		for deadline := h.now().Add(h.settle); ; {
			if pid, ok := h.fresh(c.Since); ok {
				return fmt.Sprintf("TLS decryption: tlsd restarted on the installed version (process %d, by ngfwd as it started); connections it was carrying were cut", pid), nil
			}
			if !h.now().Before(deadline) {
				break
			}
			h.sleep(time.Second)
		}
	}
	old := h.mainPID(tlsdUnit)
	t0 := h.now()
	units := tlsChangeUnits(c).list()
	if err := h.run(append([]string{"restart"}, units...)...); err != nil {
		return "", fmt.Errorf("restarting %s: %w", strings.Join(units, " and "), err)
	}
	var last string
	for deadline := t0.Add(h.wait); ; {
		pid := h.mainPID(tlsdUnit)
		st := h.state(tlsdUnit)
		switch {
		case st != "active":
			last = "tlsd is " + st
		case pid == 0 || pid == old:
			last = fmt.Sprintf("tlsd is still process %d", pid)
		case h.exe(pid) != tlsdPath:
			last = fmt.Sprintf("process %d runs %q, not the installed %s", pid, h.exe(pid), tlsdPath)
		case c.Loop && h.state(loopUnit) != "active":
			last = "the loop (" + loopUnit + ") is " + h.state(loopUnit)
		default:
			s, err := h.status()
			switch {
			case err != nil:
				last = err.Error()
			case s.Started.Before(t0.Add(-time.Second)):
				last = "tlsd reports it started at " + s.Started.Format(time.RFC3339) + ", before the restart"
			default:
				what := "tlsd"
				if c.Loop {
					what = "tlsd and its loop"
				}
				return fmt.Sprintf("TLS decryption: %s restarted on the installed version (process %d); connections it was carrying were cut", what, pid), nil
			}
		}
		if !h.now().Before(deadline) {
			break
		}
		h.sleep(time.Second)
	}
	j := h.journal()
	if j != "" {
		j = "; its log: " + strings.ReplaceAll(j, "\n", " | ")
	}
	return "", fmt.Errorf("the new tlsd isn't running after %s (%s)%s", h.wait, last, j)
}

// fresh: tlsd is active, runs the installed binary and started after since.
func (h tlsHost) fresh(since time.Time) (int, bool) {
	pid := h.mainPID(tlsdUnit)
	if h.state(tlsdUnit) != "active" || pid == 0 || h.exe(pid) != tlsdPath {
		return 0, false
	}
	s, err := h.status()
	if err != nil || s.Started.Before(since.Add(-time.Second)) {
		return 0, false
	}
	return pid, true
}

func (h tlsHost) queue(c upgrade.TLSChange) (string, error) {
	if !running(h.state(tlsdUnit)) {
		return "", nil
	}
	units := tlsChangeUnits(c).list()
	if err := h.run(append([]string{"--no-block", "restart"}, units...)...); err != nil {
		return "", err
	}
	return "TLS decryption restarts once ngfwd is up (connections through tlsd are cut)", nil
}

func (a *appliance) ActivateTLS(c upgrade.TLSChange) (string, error) {
	return realTLSHost().activate(c)
}
func (a *appliance) QueueTLS(c upgrade.TLSChange) (string, error) { return realTLSHost().queue(c) }
