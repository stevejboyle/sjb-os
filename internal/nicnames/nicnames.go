// Package nicnames names the appliance's extra NICs. First boot names the
// first three NICs mgmt, inside and outside (by PCI address); any further
// physical Ethernet NIC gets the next free name nic3, nic4, ... in PCI
// order, with a systemd .link file (matched by MAC) so the name survives
// reboots. ngfwd runs it at start, before it applies the network config,
// and again every 10 s, so a NIC added while the appliance runs is named
// within seconds (0.9.20-r04).
//
// An extra NIC is a bond member or (0.9.20-r04) an interface of its own;
// internal/netdev keeps every nicN the config doesn't use administratively
// down.
package nicnames

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Roles are the names first boot gives; they are never renamed.
var Roles = []string{"mgmt", "inside", "outside"}

// First is the number of the first extra NIC (nic3: after the three roles).
const First = 3

var extraRE = regexp.MustCompile(`^nic([0-9]+)$`)

// IsExtra reports whether name is an extra NIC's name (nic3, nic4, ...).
func IsExtra(name string) bool {
	m := extraRE.FindStringSubmatch(name)
	if m == nil {
		return false
	}
	n, err := strconv.Atoi(m[1])
	return err == nil && n >= First && strconv.Itoa(n) == m[1]
}

// NIC is one physical Ethernet interface.
type NIC struct {
	Name string // the kernel's current name
	MAC  string
	PCI  string // the device's bus address, for ordering
}

// Rename is one NIC that gets an extra NIC's name.
type Rename struct {
	From, To, MAC string
}

// Scan lists the physical Ethernet NICs under sysRoot (normally /sys):
// interfaces with a device link and type 1 (ARPHRD_ETHER).
func Scan(sysRoot string) ([]NIC, error) {
	dir := filepath.Join(sysRoot, "class", "net")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []NIC
	for _, e := range ents {
		base := filepath.Join(dir, e.Name())
		dev, err := filepath.EvalSymlinks(filepath.Join(base, "device"))
		if err != nil {
			continue // virtual: veth, bond, vlan, vrf, lo
		}
		typ, _ := os.ReadFile(filepath.Join(base, "type"))
		if strings.TrimSpace(string(typ)) != "1" {
			continue
		}
		mac, _ := os.ReadFile(filepath.Join(base, "address"))
		out = append(out, NIC{Name: e.Name(), MAC: strings.TrimSpace(string(mac)), PCI: filepath.Base(dev)})
	}
	slices.SortFunc(out, func(a, b NIC) int { return strings.Compare(a.PCI, b.PCI) })
	return out, nil
}

// Plan picks names for the NICs that have neither a role's name nor an extra
// NIC's: the next free nicN in PCI order. NICs already named keep their name.
func Plan(nics []NIC) []Rename {
	used := map[int]bool{}
	for _, n := range nics {
		if IsExtra(n.Name) {
			k, _ := strconv.Atoi(n.Name[3:])
			used[k] = true
		}
	}
	next := First
	var out []Rename
	for _, n := range nics {
		if slices.Contains(Roles, n.Name) || IsExtra(n.Name) || n.MAC == "" {
			continue
		}
		for used[next] {
			next++
		}
		used[next] = true
		out = append(out, Rename{From: n.Name, To: "nic" + strconv.Itoa(next), MAC: n.MAC})
	}
	return out
}

// LinkFile is the systemd .link file that keeps an extra NIC's name, in the
// same form first boot writes for the roles.
func LinkFile(r Rename) string {
	return fmt.Sprintf("[Match]\nMACAddress=%s\nType=ether\n\n[Link]\nName=%s\n", r.MAC, r.To)
}

// LinkPath is where LinkFile goes in dir (/etc/systemd/network).
func LinkPath(dir, name string) string { return filepath.Join(dir, "10-"+name+".link") }

// Namer applies a Plan.
type Namer struct {
	SysRoot string                           // /sys
	LinkDir string                           // /etc/systemd/network
	Run     func(args ...string) error       // runs ip with these arguments
	Log     func(format string, args ...any) // may be nil
}

// Apply names every unnamed physical NIC: it writes the .link file first
// (so the next boot agrees), then renames the link (down, then rename; it
// stays down, and netdev brings it up if a bond uses it). It returns what it
// renamed; a NIC that can't be renamed is reported and the rest go ahead.
func (n Namer) Apply() ([]Rename, error) {
	nics, err := Scan(n.SysRoot)
	if err != nil {
		return nil, err
	}
	var done []Rename
	var errs []string
	for _, r := range Plan(nics) {
		if err := writeFile(LinkPath(n.LinkDir, r.To), LinkFile(r)); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", r.From, err))
			continue
		}
		if err := n.Run("link", "set", r.From, "down"); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", r.From, err))
			continue
		}
		if err := n.Run("link", "set", r.From, "name", r.To); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", r.From, err))
			continue
		}
		if n.Log != nil {
			n.Log("extra NIC %s (%s) is now %s", r.From, r.MAC, r.To)
		}
		done = append(done, r)
	}
	if len(errs) > 0 {
		return done, fmt.Errorf("naming extra NICs: %s", strings.Join(errs, "; "))
	}
	return done, nil
}

func writeFile(path, data string) error {
	if old, err := os.ReadFile(path); err == nil && string(old) == data {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(data), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
