package config

import (
	"fmt"
	"regexp"
	"slices"

	"github.com/stevejboyle/sjb-os/internal/nicnames"
)

// BondActiveBackup is the bond mode where one member carries the traffic
// and the others take over if its link fails. It's the only mode in this
// release: LACP (802.3ad) needs a partner that negotiates it, and no virtual
// switch does that with a VM.
const BondActiveBackup = "active-backup"

// bondNameRE: a kernel interface name with no dot (a dot means a VLAN).
var bondNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$`)

// Bond joins extra NICs (nic3, nic4, ...) into one interface. The bond is
// then listed under interfaces like any other (a zone and an address, or a
// trunk with VLAN subinterfaces such as lag1.30).
type Bond struct {
	Name    string   `yaml:"name" json:"name"`
	Mode    string   `yaml:"mode,omitempty" json:"mode"` // active-backup (the default)
	Members []string `yaml:"members" json:"members"`     // nic3, nic4, ...
	// Primary is the member that carries traffic whenever its link is up;
	// none means whichever came up first keeps it.
	Primary string `yaml:"primary,omitempty" json:"primary"`
}

// ModeOf is the bond's mode, defaulted.
func (b Bond) ModeOf() string {
	if b.Mode == "" {
		return BondActiveBackup
	}
	return b.Mode
}

// BondOf returns the bond a NIC is a member of, or "".
func (c *Config) BondOf(nic string) string {
	for _, b := range c.Bonds {
		if slices.Contains(b.Members, nic) {
			return b.Name
		}
	}
	return ""
}

// LLDP sends and receives LLDP (IEEE 802.1AB) on data interfaces, through
// lldpd.
type LLDP struct {
	// Enabled: "on" runs lldpd; off (also when unset) stops it.
	Enabled string `yaml:"enabled,omitempty" json:"enabled"`
	// Mode: rx-and-tx (the default), rx-only or tx-only.
	Mode string `yaml:"mode,omitempty" json:"mode"`
	// Interfaces LLDP runs on: data interfaces or bonds (a bond means its
	// members, since LLDP is per physical link). None means every physical
	// data interface: inside, outside and every bond member; the management
	// interface only when listed.
	Interfaces []string `yaml:"interfaces,omitempty" json:"interfaces"`
}

// LLDP modes.
const (
	LLDPRxTx   = "rx-and-tx"
	LLDPRxOnly = "rx-only"
	LLDPTxOnly = "tx-only"
)

// On reports whether lldpd runs.
func (l LLDP) On() bool { return l.Enabled == "on" }

// ModeOf is the LLDP mode, defaulted.
func (l LLDP) ModeOf() string {
	if l.Mode == "" {
		return LLDPRxTx
	}
	return l.Mode
}

// LLDPPorts lists the physical interfaces LLDP runs on: the configured
// interfaces with bonds expanded to their members and VLAN subinterfaces
// left out (LLDP is untagged, on the link), or by default inside, outside
// and every bond member. Order follows the config; no duplicates.
func (c *Config) LLDPPorts() []string {
	var out []string
	add := func(n string) {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	bonds := map[string][]string{}
	for _, b := range c.Bonds {
		bonds[b.Name] = b.Members
	}
	names := c.LLDP.Interfaces
	if len(names) == 0 {
		for _, in := range c.Interfaces {
			if _, _, vlan := ParseVLAN(in.Name); vlan || in.Name == c.System.MgmtInterface || in.Name == WireGuardDevice {
				continue
			}
			names = append(names, in.Name)
		}
	}
	for _, n := range names {
		if m, ok := bonds[n]; ok {
			for _, x := range m {
				add(x)
			}
		} else if _, _, vlan := ParseVLAN(n); !vlan {
			add(n)
		}
	}
	return out
}

func (v *validator) bonds(c *Config, ifaces map[string]bool) {
	member := map[string]string{}
	seen := map[string]bool{}
	for i, b := range c.Bonds {
		p := fmt.Sprintf("bonds[%d] %q", i, b.Name)
		switch {
		case b.Name == "":
			v.add(p, "name required")
		case !bondNameRE.MatchString(b.Name):
			v.add(p, "invalid name (letters, digits, _ and -, at most 15 characters)")
		case slices.Contains(nicnames.Roles, b.Name) || nicnames.IsExtra(b.Name):
			v.add(p, "%q is a NIC's name; name the bond something else, e.g. lag1", b.Name)
		case seen[b.Name]:
			v.add(p, "duplicate bond")
		}
		seen[b.Name] = true
		switch b.ModeOf() {
		case BondActiveBackup:
		case "802.3ad", "lacp":
			v.add(p, "LACP (802.3ad) isn't supported in this release; use mode active-backup")
		default:
			v.add(p, "mode must be active-backup, got %q", b.Mode)
		}
		if len(b.Members) < 2 {
			v.add(p, "a bond needs at least 2 members (extra NICs such as nic3 and nic4)")
		}
		for _, m := range b.Members {
			switch {
			case !nicnames.IsExtra(m):
				v.add(p, "member %q: only extra NICs (nic3, nic4, ...) can be bond members", m)
			case member[m] == b.Name:
				v.add(p, "member %q is listed twice", m)
			case member[m] != "":
				v.add(p, "member %q is already in bond %q", m, member[m])
			case ifaces[m]:
				v.add(p, "member %q is also listed under interfaces; a bond member carries no zone or address of its own", m)
			}
			if member[m] == "" {
				member[m] = b.Name
			}
		}
		if b.Primary != "" && !slices.Contains(b.Members, b.Primary) {
			v.add(p, "primary %q is not one of the members", b.Primary)
		}
		if b.Name != "" && !ifaces[b.Name] {
			v.add(p, "add the bond under interfaces too (set interface %s zone ...), or VLAN subinterfaces on it", b.Name)
		}
	}
	// An extra NIC is a bond member or an interface of its own (a member
	// listed under interfaces is refused above), never both.
	for i, in := range c.Interfaces {
		if parent, _, vlan := ParseVLAN(in.Name); vlan && nicnames.IsExtra(parent) && member[parent] != "" {
			v.add(fmt.Sprintf("interfaces[%d] %q", i, in.Name), "VLANs go on the bond (%s), not on a member", member[parent])
		}
	}
}

func (v *validator) lldp(c *Config, ifaces map[string]bool) {
	l := c.LLDP
	switch l.Enabled {
	case "", "on", "off":
	default:
		v.add("lldp.enabled", "must be on or off, got %q", l.Enabled)
	}
	switch l.ModeOf() {
	case LLDPRxTx, LLDPRxOnly, LLDPTxOnly:
	default:
		v.add("lldp.mode", "must be rx-and-tx, rx-only or tx-only, got %q", l.Mode)
	}
	seen := map[string]bool{}
	for _, n := range l.Interfaces {
		switch {
		case seen[n]:
			v.add("lldp.interfaces", "%q is listed twice", n)
		case !ifaces[n]:
			v.add("lldp.interfaces", "%q is not an interface in the config", n)
		}
		if parent, _, vlan := ParseVLAN(n); vlan {
			v.add("lldp.interfaces", "%q: LLDP runs on the link, not a VLAN; name %s instead", n, parent)
		}
		if n == WireGuardDevice {
			v.add("lldp.interfaces", "%q is the WireGuard tunnel; LLDP runs on physical links", n)
		}
		seen[n] = true
	}
	if l.On() && len(c.LLDPPorts()) == 0 {
		v.add("lldp", "LLDP is on but there is no interface to run it on")
	}
}
