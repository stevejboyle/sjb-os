package netdev

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// BondMember is one member's state in a bond.
type BondMember struct {
	Name     string `json:"name"`
	Link     string `json:"link"`   // up, down (the bond's MII check)
	Active   bool   `json:"active"` // carries the traffic (active-backup)
	Failures int    `json:"link_failures"`
}

// BondStatus is a bond's live state, from sysfs.
type BondStatus struct {
	Name    string       `json:"name"`
	Mode    string       `json:"mode"`
	Active  string       `json:"active,omitempty"` // the member carrying traffic, or "" (none up)
	Members []BondMember `json:"members"`
	Error   string       `json:"error,omitempty"`
}

// ReadBond reads a bond's state under sysRoot (normally /sys).
func ReadBond(sysRoot, name string) BondStatus {
	st := BondStatus{Name: name, Members: []BondMember{}}
	dir := filepath.Join(sysRoot, "class", "net", name, "bonding")
	read := func(p string) string {
		b, _ := os.ReadFile(p)
		return strings.TrimSpace(string(b))
	}
	mode := read(filepath.Join(dir, "mode"))
	if mode == "" {
		st.Error = "the bond doesn't exist"
		return st
	}
	st.Mode, _, _ = strings.Cut(mode, " ") // "active-backup 1"
	st.Active = read(filepath.Join(dir, "active_slave"))
	for _, m := range strings.Fields(read(filepath.Join(dir, "slaves"))) {
		sd := filepath.Join(sysRoot, "class", "net", m, "bonding_slave")
		n, _ := strconv.Atoi(read(filepath.Join(sd, "link_failure_count")))
		st.Members = append(st.Members, BondMember{Name: m, Link: read(filepath.Join(sd, "mii_status")), Active: m == st.Active, Failures: n})
	}
	return st
}
