// Package timesync keeps the appliance's clock: system.ntp_servers become
// a systemd-timesyncd drop-in, and the sync state comes from timedatectl.
// The online update's release index expiry is only checked while the clock
// is synchronized.
package timesync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/stevejboyle/sjb-os/internal/sysname"
)

// DropIn is the file ngfwd owns in timesyncd's drop-in directory.
const DropIn = "50-sjb-os.conf"

// MaxServers bounds system.ntp_servers.
const MaxServers = 8

// ValidServer reports whether s is an NTP server name or IPv4 address.
func ValidServer(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Is4()
	}
	return strings.Contains(s, ".") && sysname.Valid(s)
}

// Syncer applies the configured servers.
type Syncer interface {
	// Sync writes the drop-in for servers (none: Debian's defaults) and
	// restarts timesyncd when it changed.
	Sync(servers []string) (changed bool, err error)
}

// Status is the clock's state.
type Status struct {
	Available bool      `json:"available"` // timedatectl answered
	Time      time.Time `json:"time"`
	Synced    bool      `json:"synchronized"`
	NTP       bool      `json:"ntp"`              // timesyncd running
	Server    string    `json:"server,omitempty"` // the one in use
	Servers   []string  `json:"servers"`          // configured ("": Debian's defaults)
}

// Timesyncd is the appliance's Syncer and status reader.
type Timesyncd struct {
	Dir string // /etc/systemd/timesyncd.conf.d
	// Restart restarts timesyncd after a change (nil: systemctl).
	Restart func() error
}

func run(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
}

// Sync implements Syncer.
func (t *Timesyncd) Sync(servers []string) (bool, error) {
	p := filepath.Join(t.Dir, DropIn)
	old, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	var want []byte
	if len(servers) > 0 {
		want = []byte("# Written by ngfwd from system.ntp_servers; edits are replaced.\n[Time]\nNTP=" + strings.Join(servers, " ") + "\n")
	}
	if bytes.Equal(old, want) {
		return false, nil
	}
	if want == nil {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	} else {
		if err := os.MkdirAll(t.Dir, 0o755); err != nil {
			return false, err
		}
		tmp := p + ".new"
		if err := os.WriteFile(tmp, want, 0o644); err != nil {
			return false, err
		}
		if err := os.Rename(tmp, p); err != nil {
			return false, err
		}
	}
	restart := t.Restart
	if restart == nil {
		restart = func() error {
			if out, err := run(10*time.Second, "systemctl", "try-restart", "systemd-timesyncd"); err != nil {
				return fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	if err := restart(); err != nil {
		return true, fmt.Errorf("restarting systemd-timesyncd: %w", err)
	}
	return true, nil
}

// Read reports the clock's state.
func (t *Timesyncd) Read(servers []string) Status {
	st := Status{Time: time.Now().UTC(), Servers: servers}
	if st.Servers == nil {
		st.Servers = []string{}
	}
	out, err := run(5*time.Second, "timedatectl", "show", "-p", "NTPSynchronized", "-p", "NTP")
	if err != nil {
		return st
	}
	st.Available = true
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "NTPSynchronized":
			st.Synced = v == "yes"
		case "NTP":
			st.NTP = v == "yes"
		}
	}
	if out, err := run(5*time.Second, "timedatectl", "show-timesync", "-p", "ServerName", "--value"); err == nil {
		st.Server = strings.TrimSpace(string(out))
	}
	return st
}

// Synced reports whether the clock is synchronized, and why not.
func Synced() (bool, string) {
	out, err := run(5*time.Second, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
	if err != nil {
		return false, "timedatectl didn't answer: " + err.Error()
	}
	if strings.TrimSpace(string(out)) != "yes" {
		return false, "no NTP server has answered yet (show system time)"
	}
	return true, ""
}

// Noop leaves time alone (tests, development).
type Noop struct{}

// Sync implements Syncer.
func (Noop) Sync([]string) (bool, error) { return false, nil }
