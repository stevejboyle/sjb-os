// Package lldp runs LLDP (IEEE 802.1AB) through lldpd: the running config
// becomes lldpd's configuration file, and the neighbours lldpd has heard
// come back from lldpcli. lldpd only runs while ngfwd's file exists (a unit
// drop-in makes the file a condition), so installing the package never
// starts it, and turning LLDP off removes the file.
package lldp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/stevejboyle/sjb-os/internal/config"
	"github.com/stevejboyle/sjb-os/internal/sysd"
)

// ConfPath is the file ngfwd writes; lldpd reads only it (-O).
const ConfPath = "/etc/lldpd.d/sjb-os.conf"

const unit = "lldpd.service"

// Compile turns the config into lldpd's configuration (lldpcli commands),
// or "" when LLDP is off. version goes in the system description.
func Compile(cfg *config.Config, version string) string {
	if cfg == nil || !cfg.LLDP.On() {
		return ""
	}
	ports := cfg.LLDPPorts()
	if len(ports) == 0 {
		return ""
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# SJB-OS LLDP: written by ngfwd from the running config. Don't edit:")
	w("# changes are overwritten at the next commit (set lldp ... in the CLI).")
	host := cfg.System.Hostname
	if host == "" {
		host = "sjb-fw"
	}
	w("configure system hostname %s", quote(host))
	desc := "SJB-OS"
	if version != "" {
		desc += " " + version
	}
	w("configure system description %s", quote(desc))
	w("configure system platform %s", quote("SJB-OS"))
	// Only the listed links: never a VLAN, the loop's veths or anything
	// else, and the chassis ID from the same links.
	w("configure system interface pattern %s", strings.Join(ports, ","))
	if m := cfg.System.MgmtInterface; m != "" {
		// The management address neighbours show is mgmt's, where the
		// web UI and SSH are.
		w("configure system ip management pattern %s", m)
	}
	w("configure lldp portidsubtype ifname")
	w("configure lldp status %s", cfg.LLDP.ModeOf())
	return b.String()
}

func quote(s string) string { return strconv.Quote(s) }

// Neighbor is one LLDP neighbour heard on a port.
type Neighbor struct {
	Interface   string   `json:"interface"`
	ChassisID   string   `json:"chassis_id"`
	SystemName  string   `json:"system_name,omitempty"`
	SystemDescr string   `json:"system_description,omitempty"`
	PortID      string   `json:"port_id"`
	PortDescr   string   `json:"port_description,omitempty"`
	MgmtAddrs   []string `json:"management_addresses,omitempty"`
	TTL         int      `json:"ttl,omitempty"`
	Age         string   `json:"age,omitempty"`
}

// json0 values: lldpcli's "json0" format always uses lists of objects with
// a "value" (and sometimes a "type"), so the shape never changes with the
// number of entries.
type val struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func first(v []val) string {
	if len(v) == 0 {
		return ""
	}
	return v[0].Value
}

// ParseNeighbors reads `lldpcli -f json0 show neighbors details`.
func ParseNeighbors(data []byte) ([]Neighbor, error) {
	var doc struct {
		LLDP []struct {
			Interface []struct {
				Name    string `json:"name"`
				Age     string `json:"age"`
				Chassis []struct {
					ID     []val `json:"id"`
					Name   []val `json:"name"`
					Descr  []val `json:"descr"`
					MgmtIP []val `json:"mgmt-ip"`
				} `json:"chassis"`
				Port []struct {
					ID    []val `json:"id"`
					Descr []val `json:"descr"`
					TTL   []val `json:"ttl"`
				} `json:"port"`
			} `json:"interface"`
		} `json:"lldp"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("reading lldpcli's neighbours: %w", err)
	}
	out := []Neighbor{}
	for _, l := range doc.LLDP {
		for _, in := range l.Interface {
			n := Neighbor{Interface: in.Name, Age: strings.TrimSpace(in.Age)}
			if len(in.Chassis) > 0 {
				c := in.Chassis[0]
				n.ChassisID, n.SystemName, n.SystemDescr = first(c.ID), first(c.Name), first(c.Descr)
				for _, m := range c.MgmtIP {
					n.MgmtAddrs = append(n.MgmtAddrs, m.Value)
				}
			}
			if len(in.Port) > 0 {
				p := in.Port[0]
				n.PortID, n.PortDescr = first(p.ID), first(p.Descr)
				n.TTL, _ = strconv.Atoi(first(p.TTL))
			}
			out = append(out, n)
		}
	}
	return out, nil
}

// Runner applies lldpd's configuration and reads its neighbours.
type Runner interface {
	// Available reports whether lldpd is installed (an upgrade installs it
	// in the background after the bundle).
	Available() bool
	// Apply writes conf and restarts lldpd; "" stops it and removes the
	// file.
	Apply(conf string) error
	// Running reports whether lldpd is active.
	Running() bool
	// Neighbors lists what lldpd has heard.
	Neighbors() ([]Neighbor, error)
}

// Noop manages nothing (development machines, tests).
type Noop struct{}

func (Noop) Available() bool { return false }
func (Noop) Apply(conf string) error {
	if conf == "" {
		return nil
	}
	return errors.New("lldpd isn't managed on this system")
}
func (Noop) Running() bool                  { return false }
func (Noop) Neighbors() ([]Neighbor, error) { return []Neighbor{}, nil }

// Exec is the appliance's lldpd, driven through systemd.
type Exec struct {
	Binary string // default /usr/sbin/lldpd
	CLI    string // default /usr/sbin/lldpcli
	Conf   string // default ConfPath
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func (e Exec) Available() bool {
	_, err := os.Stat(or(e.Binary, "/usr/sbin/lldpd"))
	return err == nil
}

func (e Exec) Running() bool { return sysd.Active(unit) }

func run(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		var ee *exec.ExitError
		msg := ""
		if errors.As(err, &ee) {
			msg = strings.TrimSpace(string(ee.Stderr))
		}
		return out, fmt.Errorf("%s %s: %v %s", name, strings.Join(args, " "), err, msg)
	}
	return out, nil
}

// Apply writes conf (atomically) and restarts lldpd, or stops it and
// removes the file.
func (e Exec) Apply(conf string) error {
	path := or(e.Conf, ConfPath)
	if conf == "" {
		if e.Running() {
			if _, err := run("systemctl", "stop", unit); err != nil {
				return err
			}
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(conf), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	run("systemctl", "reset-failed", unit)
	_, err := run("systemctl", "restart", unit)
	return err
}

func (e Exec) Neighbors() ([]Neighbor, error) {
	out, err := run(or(e.CLI, "/usr/sbin/lldpcli"), "-f", "json0", "show", "neighbors", "details")
	if err != nil {
		return nil, err
	}
	return ParseNeighbors(out)
}

// ShortAge turns lldpd's age ("0 day, 00:08:10", "2 days, 03:04:05") into
// a short form: 8m10s, 3h4m, 2d3h, 45s. Anything else comes back as is.
func ShortAge(s string) string {
	var d, h, m, sec int
	var unit string
	if n, err := fmt.Sscanf(strings.TrimSpace(s), "%d %s %d:%d:%d", &d, &unit, &h, &m, &sec); err != nil || n != 5 ||
		!strings.HasPrefix(unit, "day") || h > 23 || m > 59 || sec > 59 || d < 0 || h < 0 || m < 0 || sec < 0 {
		return s
	}
	switch {
	case d > 0:
		return fmt.Sprintf("%dd%dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh%dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%ds", m, sec)
	}
	return fmt.Sprintf("%ds", sec)
}
