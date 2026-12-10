// Package netdev keeps the kernel's VRF devices, bonds and VLAN
// subinterfaces in step with the config. ngfwd owns only what it creates: VRF
// devices named vrf-<name> (never vrf-mgmt, which first boot owns), bonds,
// and interfaces whose name contains a dot (VLAN subinterfaces such as
// inside.20). Of the physical NICs it touches only the extra ones (nic3,
// nic4, ...): bond members are enslaved and brought up, and every other
// extra NIC is kept down, so no unconfigured, unfiltered link is ever up.
// mgmt, inside and outside are never touched. It also owns the WireGuard
// tunnel wg0 (kind wireguard), configured with `wg syncconf`.
package netdev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stevejboyle/sjb-os/internal/nicnames"
)

// VRF is a wanted VRF device.
type VRF struct {
	Dev   string `json:"device"` // vrf-<name>
	Table int    `json:"table"`
}

// VLAN is a wanted VLAN subinterface.
type VLAN struct {
	Name   string `json:"name"`   // inside.20
	Parent string `json:"parent"` // inside
	ID     int    `json:"vlan"`
	VRF    string `json:"vrf_device,omitempty"` // vrf-<name>, or "" for the default VRF
	Addr   string `json:"address,omitempty"`    // CIDR, or "" for none
}

// Bond is a wanted bond of extra NICs.
type Bond struct {
	Name    string   `json:"name"`              // lag1
	Mode    string   `json:"mode"`              // active-backup
	Members []string `json:"members"`           // nic3, nic4
	Primary string   `json:"primary,omitempty"` // a member, or ""
	Addr    string   `json:"address,omitempty"` // CIDR, or "" (a trunk bond has none)
}

// NIC is an extra NIC used as an interface of its own (not a bond member).
type NIC struct {
	Name string `json:"name"`              // nic5
	Addr string `json:"address,omitempty"` // CIDR, or "" (a trunk has none)
}

// WireGuard is the wanted remote-access tunnel.
type WireGuard struct {
	Name string // wg0
	Addr string // the firewall's tunnel address, CIDR
	// Conf is the config `wg syncconf` loads (private key, port, peers).
	// It holds the private key: never log it.
	Conf string
}

// Want is everything ngfwd should have in place.
type Want struct {
	VRFs  []VRF
	Bonds []Bond
	NICs  []NIC
	VLANs []VLAN
	// WireGuard is nil when the tunnel is off: any wg0 is then deleted.
	WireGuard *WireGuard
}

// State reports one wanted device.
type State struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"` // vrf, bond or vlan
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Syncer makes the kernel match a Want.
type Syncer interface {
	Sync(Want) ([]State, error)
}

// Noop changes nothing (development machines without ip).
type Noop struct{}

// Sync reports every device as not in place.
func (Noop) Sync(w Want) ([]State, error) {
	var out []State
	for _, v := range w.VRFs {
		out = append(out, State{Name: v.Dev, Kind: "vrf", Error: "devices are not managed on this system"})
	}
	for _, b := range w.Bonds {
		out = append(out, State{Name: b.Name, Kind: "bond", Error: "devices are not managed on this system"})
	}
	for _, n := range w.NICs {
		out = append(out, State{Name: n.Name, Kind: "nic", Error: "devices are not managed on this system"})
	}
	for _, v := range w.VLANs {
		out = append(out, State{Name: v.Name, Kind: "vlan", Error: "devices are not managed on this system"})
	}
	if w.WireGuard != nil {
		out = append(out, State{Name: w.WireGuard.Name, Kind: "wireguard", Error: "devices are not managed on this system"})
	}
	return out, nil
}

// Exec drives the ip command.
type Exec struct {
	Path string
	Run  func(args ...string) ([]byte, error) // tests replace it
	// SysNet is the sysfs network directory (default /sys/class/net). A
	// bond's primary can only be cleared there: ip needs a member's name.
	SysNet string
	// WG is the wg binary (default wg); RunWG replaces it in tests.
	WG    string
	RunWG func(args ...string) ([]byte, error)
	// WGConf is where the tunnel's config is written for wg syncconf
	// (default /etc/wireguard/sjb-os-wg0.conf, mode 0600, in a 0700
	// directory). It holds the server's private key, so it sits where wg
	// may read keys: Ubuntu's AppArmor profile for wg (not in Debian 13
	// yet) lets it open files under /etc/wireguard only, and refused
	// /run/sjb-os with "fopen: Permission denied".
	WGConf string
}

func (e Exec) wgConf() string {
	if e.WGConf != "" {
		return e.WGConf
	}
	return "/etc/wireguard/sjb-os-wg0.conf"
}

func (e Exec) wg(args ...string) ([]byte, error) {
	var out []byte
	var err error
	if e.RunWG != nil {
		out, err = e.RunWG(args...)
	} else {
		path := e.WG
		if path == "" {
			path = "wg"
		}
		// Bounded: the poll and every resync wait for it.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err = exec.CommandContext(ctx, path, args...).CombinedOutput()
	}
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			return out, fmt.Errorf("wireguard-tools isn't installed yet (an upgrade installs it in the background)")
		}
		return out, fmt.Errorf("wg %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// WGDump runs `wg show <dev> dump` (peer state for status and tags).
func (e Exec) WGDump(dev string) (string, error) {
	out, err := e.wg("show", dev, "dump")
	return string(out), err
}

func (e Exec) sysNet() string {
	if e.SysNet != "" {
		return e.SysNet
	}
	return "/sys/class/net"
}

// clearPrimary removes a bond's primary preference and checks the kernel
// dropped it.
func (e Exec) clearPrimary(bond, old string) error {
	p := filepath.Join(e.sysNet(), bond, "bonding", "primary")
	if err := os.WriteFile(p, []byte("\n"), 0o644); err != nil {
		return fmt.Errorf("clearing primary %s: %w", old, err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return fmt.Errorf("checking primary was cleared: %w", err)
	}
	if got := strings.TrimSpace(string(b)); got != "" {
		return fmt.Errorf("primary %s removed from the config, but the kernel still prefers %s", old, got)
	}
	return nil
}

func (e Exec) run(args ...string) ([]byte, error) {
	var out []byte
	var err error
	if e.Run != nil {
		out, err = e.Run(args...)
	} else {
		path := e.Path
		if path == "" {
			path = "ip"
		}
		out, err = exec.Command(path, args...).CombinedOutput()
	}
	if err != nil {
		return out, fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

type link struct {
	Name     string `json:"ifname"`
	Master   string `json:"master"`
	Parent   string `json:"link"`
	OperUp   string `json:"operstate"`
	Flags    []string
	LinkInfo struct {
		Kind string `json:"info_kind"`
		Data struct {
			Table   int    `json:"table"`
			ID      int    `json:"id"`
			Mode    string `json:"mode"`    // bond
			Primary string `json:"primary"` // bond
		} `json:"info_data"`
	} `json:"linkinfo"`
	AddrInfo []struct {
		Family string `json:"family"`
		Local  string `json:"local"`
		Prefix int    `json:"prefixlen"`
		Scope  string `json:"scope"`
	} `json:"addr_info"`
}

func (l link) owned() bool {
	switch l.LinkInfo.Kind {
	case "vrf":
		return strings.HasPrefix(l.Name, "vrf-") && l.Name != "vrf-mgmt"
	case "vlan":
		return strings.Contains(l.Name, ".")
	case "bond":
		return true // the appliance has no bonds but ngfwd's
	case "wireguard":
		return true // likewise wg0
	}
	return false
}

func (l link) up() bool { return slices.Contains(l.Flags, "UP") }

func (l link) addrs() []string {
	var out []string
	for _, a := range l.AddrInfo {
		if a.Family == "inet" && a.Scope == "global" {
			out = append(out, a.Local+"/"+strconv.Itoa(a.Prefix))
		}
	}
	return out
}

// Sync removes owned devices that aren't wanted, then creates or fixes the
// wanted ones. A device that can't be set up (say, its parent is missing)
// gets an error State; the others still go ahead.
func (e Exec) Sync(w Want) ([]State, error) {
	out, err := e.run("-j", "-d", "addr", "show")
	if err != nil {
		return nil, err
	}
	var links []link
	if err := json.Unmarshal(out, &links); err != nil {
		return nil, fmt.Errorf("reading interfaces: %w", err)
	}
	have := map[string]link{}
	for _, l := range links {
		have[l.Name] = l
	}
	wantVRF := map[string]VRF{}
	for _, v := range w.VRFs {
		wantVRF[v.Dev] = v
	}
	wantVLAN := map[string]VLAN{}
	for _, v := range w.VLANs {
		wantVLAN[v.Name] = v
	}
	wantBond := map[string]Bond{}
	wantNIC := map[string]bool{}
	for _, n := range w.NICs {
		wantNIC[n.Name] = true
	}
	memberOf := map[string]string{}
	for _, b := range w.Bonds {
		wantBond[b.Name] = b
		for _, m := range b.Members {
			memberOf[m] = b.Name
		}
	}

	// Remove owned devices that are no longer wanted, or that differ in a
	// way only re-creating fixes (VRF table, VLAN id or parent, bond mode).
	// VLANs first: they may sit on a bond or be enslaved to a VRF being
	// removed. Deleting a bond releases its members.
	for _, kind := range []string{"wireguard", "vlan", "bond", "vrf"} {
		for _, l := range links {
			if l.LinkInfo.Kind != kind || !l.owned() {
				continue
			}
			keep := false
			switch kind {
			case "vlan":
				v, ok := wantVLAN[l.Name]
				keep = ok && v.ID == l.LinkInfo.Data.ID && v.Parent == l.Parent
			case "vrf":
				v, ok := wantVRF[l.Name]
				keep = ok && v.Table == l.LinkInfo.Data.Table
			case "bond":
				b, ok := wantBond[l.Name]
				keep = ok && b.Mode == l.LinkInfo.Data.Mode
			case "wireguard":
				keep = w.WireGuard != nil && w.WireGuard.Name == l.Name
			}
			if !keep {
				if _, err := e.run("link", "del", l.Name); err != nil {
					return nil, err
				}
				delete(have, l.Name)
				if kind == "bond" {
					for n, m := range have {
						if m.Master == l.Name {
							m.Master = ""
							have[n] = m
						}
					}
				}
			}
		}
	}

	// Extra NICs neither a bond nor the config wants: out of any bond, no
	// address and down. Bond members carry no address either: one left from
	// earlier use on its own keeps a connected route that takes the bond's
	// traffic (found on ESXi, 2026-12-07).
	for _, l := range links {
		if !nicnames.IsExtra(l.Name) || wantNIC[l.Name] {
			continue
		}
		if len(l.addrs()) > 0 {
			if _, err := e.run("addr", "flush", "dev", l.Name, "scope", "global"); err != nil {
				return nil, err
			}
		}
		if memberOf[l.Name] != "" {
			continue
		}
		cur := have[l.Name]
		if cur.Master != "" {
			if _, err := e.run("link", "set", l.Name, "nomaster"); err != nil {
				return nil, err
			}
		}
		if cur.up() {
			if _, err := e.run("link", "set", l.Name, "down"); err != nil {
				return nil, err
			}
		}
		cur.Master, cur.Flags = "", nil
		have[l.Name] = cur
	}

	var states []State
	for _, v := range w.VRFs {
		st := State{Name: v.Dev, Kind: "vrf"}
		err := e.vrf(v, have)
		if err != nil {
			st.Error = err.Error()
		}
		st.OK = err == nil
		states = append(states, st)
	}
	for _, b := range w.Bonds {
		st := State{Name: b.Name, Kind: "bond"}
		err := e.bond(b, have)
		if err != nil {
			st.Error = err.Error()
		}
		st.OK = err == nil
		states = append(states, st)
	}
	for _, n := range w.NICs {
		st := State{Name: n.Name, Kind: "nic"}
		err := e.nic(n, have)
		if err != nil {
			st.Error = err.Error()
		}
		st.OK = err == nil
		states = append(states, st)
	}
	if (len(w.Bonds) > 0 || len(w.NICs) > 0) && len(w.VLANs) > 0 {
		// VLANs may sit on a bond just made: read the links again.
		if out, err := e.run("-j", "-d", "addr", "show"); err == nil {
			var again []link
			if json.Unmarshal(out, &again) == nil {
				have = map[string]link{}
				for _, l := range again {
					have[l.Name] = l
				}
			}
		}
	}
	for _, v := range w.VLANs {
		st := State{Name: v.Name, Kind: "vlan"}
		err := e.vlan(v, have)
		if err != nil {
			st.Error = err.Error()
		}
		st.OK = err == nil
		states = append(states, st)
	}
	if w.WireGuard == nil {
		// The tunnel's config holds its private key: none left behind.
		if err := os.Remove(e.wgConf()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return states, err
		}
	}
	if wg := w.WireGuard; wg != nil {
		st := State{Name: wg.Name, Kind: "wireguard"}
		err := e.wireguard(*wg, have)
		if err != nil {
			st.Error = err.Error()
		}
		st.OK = err == nil
		states = append(states, st)
	}
	return states, nil
}

// wireguard creates the tunnel if needed, loads its config with
// `wg syncconf` (which changes only what differs, so connected peers keep
// their sessions), and gives it its address. The config file is rewritten
// only when it changed.
func (e Exec) wireguard(w WireGuard, have map[string]link) error {
	l, ok := have[w.Name]
	if !ok {
		if _, err := e.run("link", "add", w.Name, "type", "wireguard"); err != nil {
			return err
		}
	}
	path := e.wgConf()
	if cur, err := os.ReadFile(path); err != nil || string(cur) != w.Conf {
		if err := writePrivate(path, []byte(w.Conf)); err != nil {
			return fmt.Errorf("writing the tunnel's config: %w", err)
		}
	}
	if _, err := e.wg("syncconf", w.Name, path); err != nil {
		return err
	}
	return e.addrUp(w.Name, w.Addr, l, ok)
}

// writePrivate writes a file only root can read, atomically.
func writePrivate(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (e Exec) vrf(v VRF, have map[string]link) error {
	l, ok := have[v.Dev]
	if !ok {
		if _, err := e.run("link", "add", v.Dev, "type", "vrf", "table", strconv.Itoa(v.Table)); err != nil {
			return err
		}
	}
	if !ok || !l.up() {
		if _, err := e.run("link", "set", v.Dev, "up"); err != nil {
			return err
		}
	}
	return nil
}

func (e Exec) vlan(v VLAN, have map[string]link) error {
	if _, ok := have[v.Parent]; !ok {
		return fmt.Errorf("parent interface %s does not exist", v.Parent)
	}
	l, ok := have[v.Name]
	if !ok {
		if _, err := e.run("link", "add", "link", v.Parent, "name", v.Name, "type", "vlan", "id", strconv.Itoa(v.ID)); err != nil {
			return err
		}
	}
	if l.Master != v.VRF || !ok {
		if v.VRF != "" {
			if _, err := e.run("link", "set", v.Name, "master", v.VRF); err != nil {
				return err
			}
		} else if l.Master != "" {
			if _, err := e.run("link", "set", v.Name, "nomaster"); err != nil {
				return err
			}
		}
	}
	return e.addrUp(v.Name, v.Addr, l, ok)
}

// addrUp gives an owned device exactly the address want (or none) and
// brings it up. l is the device as read (ok: it existed then).
func (e Exec) addrUp(name, want string, l link, ok bool) error {
	cur := l.addrs()
	if !(len(cur) == 1 && cur[0] == want) && !(len(cur) == 0 && want == "") {
		if len(cur) > 0 {
			if _, err := e.run("addr", "flush", "dev", name, "scope", "global"); err != nil {
				return err
			}
		}
		if want != "" {
			if _, err := e.run("addr", "add", want, "dev", name); err != nil {
				return err
			}
		}
	}
	if !ok || !l.up() {
		if _, err := e.run("link", "set", name, "up"); err != nil {
			return err
		}
	}
	return nil
}

// nic sets up an extra NIC used on its own: out of any bond (a bond that no
// longer lists it released it already), its address, up.
func (e Exec) nic(n NIC, have map[string]link) error {
	l, ok := have[n.Name]
	if !ok {
		return fmt.Errorf("%s doesn't exist (add the vNIC: it is named within 10 s)", n.Name)
	}
	if l.Master != "" {
		if _, err := e.run("link", "set", n.Name, "nomaster"); err != nil {
			return err
		}
	}
	return e.addrUp(n.Name, n.Addr, l, true)
}

// bond creates the bond if needed, enslaves its members (each must be down
// to join), sets or clears the primary, and brings members and bond up. A missing
// member is reported; the bond still runs on the others.
func (e Exec) bond(b Bond, have map[string]link) error {
	// fail_over_mac active: the bond uses the active member's own MAC, so no
	// vNIC's address ever changes (ESXi port groups often reject MAC
	// changes); a failover moves the bond to the new member's MAC and
	// announces it.
	l, ok := have[b.Name]
	if !ok {
		if _, err := e.run("link", "add", b.Name, "type", "bond", "mode", b.Mode, "miimon", "100", "fail_over_mac", "active"); err != nil {
			return err
		}
	}
	// Members of this bond the config no longer lists.
	for n, m := range have {
		if m.Master == b.Name && !slices.Contains(b.Members, n) {
			if _, err := e.run("link", "set", n, "nomaster"); err != nil {
				return err
			}
			if _, err := e.run("link", "set", n, "down"); err != nil {
				return err
			}
		}
	}
	var missing []string
	for _, m := range b.Members {
		ml, exists := have[m]
		if !exists {
			missing = append(missing, m)
			continue
		}
		if ml.Master != b.Name {
			if ml.Master != "" {
				if _, err := e.run("link", "set", m, "nomaster"); err != nil {
					return err
				}
			}
			if _, err := e.run("link", "set", m, "down"); err != nil {
				return err
			}
			if _, err := e.run("link", "set", m, "master", b.Name); err != nil {
				return err
			}
			ml.Flags = nil
		}
		if !ml.up() {
			if _, err := e.run("link", "set", m, "up"); err != nil {
				return err
			}
		}
	}
	if b.Primary != "" && l.LinkInfo.Data.Primary != b.Primary && !slices.Contains(missing, b.Primary) {
		if _, err := e.run("link", "set", b.Name, "type", "bond", "primary", b.Primary); err != nil {
			return err
		}
	}
	if b.Primary == "" && l.LinkInfo.Data.Primary != "" {
		// The config dropped the primary: the kernel would keep preferring it.
		if err := e.clearPrimary(b.Name, l.LinkInfo.Data.Primary); err != nil {
			return err
		}
	}
	if err := e.addrUp(b.Name, b.Addr, l, ok); err != nil {
		return err
	}
	if len(missing) > 0 {
		return fmt.Errorf("member %s doesn't exist (the bond runs on the others; add the NIC and restart)", strings.Join(missing, ", "))
	}
	return nil
}

// Neighbor is one IPv4 ARP table entry.
type Neighbor struct {
	Address   string `json:"address"`
	Interface string `json:"interface"`
	MAC       string `json:"mac,omitempty"`
	State     string `json:"state"`
}

// Neighbors reads the kernel's IPv4 ARP table (all interfaces and VRFs).
func (e Exec) Neighbors() ([]Neighbor, error) {
	out, err := e.run("-4", "-j", "neigh", "show")
	if err != nil {
		return nil, err
	}
	var raw []struct {
		Dst    string   `json:"dst"`
		Dev    string   `json:"dev"`
		LLAddr string   `json:"lladdr"`
		State  []string `json:"state"`
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		if err := json.Unmarshal([]byte(s), &raw); err != nil {
			return nil, fmt.Errorf("reading the ARP table: %w", err)
		}
	}
	nb := make([]Neighbor, 0, len(raw))
	for _, r := range raw {
		nb = append(nb, Neighbor{Address: r.Dst, Interface: r.Dev, MAC: r.LLAddr, State: strings.Join(r.State, " ")})
	}
	return nb, nil
}
