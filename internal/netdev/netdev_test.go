package netdev

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fakeIP struct {
	show  string
	calls []string
}

func (f *fakeIP) run(args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	if strings.HasPrefix(line, "-j -d addr show") {
		return []byte(f.show), nil
	}
	f.calls = append(f.calls, line)
	return nil, nil
}

const kernel = `[
 {"ifname":"lo","flags":["LOOPBACK","UP"],"addr_info":[]},
 {"ifname":"mgmt","flags":["UP"],"master":"vrf-mgmt","addr_info":[{"family":"inet","local":"10.0.2.15","prefixlen":24,"scope":"global"}]},
 {"ifname":"vrf-mgmt","flags":["UP"],"linkinfo":{"info_kind":"vrf","info_data":{"table":100}}},
 {"ifname":"inside","flags":["UP"],"addr_info":[{"family":"inet","local":"10.10.1.1","prefixlen":24,"scope":"global"}]},
 {"ifname":"outside","flags":["UP"]},
 {"ifname":"vrf-blue","flags":["UP"],"linkinfo":{"info_kind":"vrf","info_data":{"table":1001}}},
 {"ifname":"vrf-old","flags":["UP"],"linkinfo":{"info_kind":"vrf","info_data":{"table":1009}}},
 {"ifname":"inside.20","flags":["UP"],"link":"inside","master":"vrf-blue","linkinfo":{"info_kind":"vlan","info_data":{"id":20}},
  "addr_info":[{"family":"inet","local":"10.20.0.1","prefixlen":24,"scope":"global"}]},
 {"ifname":"inside.30","flags":[],"link":"inside","linkinfo":{"info_kind":"vlan","info_data":{"id":30}},
  "addr_info":[{"family":"inet","local":"10.30.0.9","prefixlen":24,"scope":"global"}]},
 {"ifname":"inside.99","flags":["UP"],"link":"inside","linkinfo":{"info_kind":"vlan","info_data":{"id":99}}}
]`

func TestSync(t *testing.T) {
	f := &fakeIP{show: kernel}
	states, err := Exec{Run: f.run}.Sync(Want{
		VRFs: []VRF{{Dev: "vrf-blue", Table: 1001}, {Dev: "vrf-red", Table: 1002}},
		VLANs: []VLAN{
			{Name: "inside.20", Parent: "inside", ID: 20, VRF: "vrf-blue", Addr: "10.20.0.1/24"}, // already right
			{Name: "inside.30", Parent: "inside", ID: 30, VRF: "vrf-red", Addr: "10.30.0.1/24"},  // move, readdress, up
			{Name: "outside.40", Parent: "outside", ID: 40, Addr: "192.0.2.1/24"},                // new, default VRF
			{Name: "ghost.50", Parent: "ghost", ID: 50},                                          // parent missing
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"link del inside.99",
		"link del vrf-old",
		"link add vrf-red type vrf table 1002",
		"link set vrf-red up",
		"link set inside.30 master vrf-red",
		"addr flush dev inside.30 scope global",
		"addr add 10.30.0.1/24 dev inside.30",
		"link set inside.30 up",
		"link add link outside name outside.40 type vlan id 40",
		"addr add 192.0.2.1/24 dev outside.40",
		"link set outside.40 up",
	}
	if got := strings.Join(f.calls, "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("ip calls:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
	if len(states) != 6 || !states[0].OK || !states[2].OK || states[5].OK || !strings.Contains(states[5].Error, "parent interface ghost") {
		t.Fatalf("states: %+v", states)
	}
}

func TestSyncRecreatesOnTableOrIDChange(t *testing.T) {
	f := &fakeIP{show: kernel}
	_, err := Exec{Run: f.run}.Sync(Want{
		VRFs:  []VRF{{Dev: "vrf-blue", Table: 1005}},
		VLANs: []VLAN{{Name: "inside.20", Parent: "inside", ID: 20, VRF: "vrf-blue", Addr: "10.20.0.1/24"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(f.calls, "\n")
	if !strings.Contains(got, "link del vrf-blue") || !strings.Contains(got, "link add vrf-blue type vrf table 1005") {
		t.Fatalf("table change should re-create the VRF:\n%s", got)
	}
}

func TestNeverTouchesFirstBootDevices(t *testing.T) {
	f := &fakeIP{show: kernel}
	if _, err := (Exec{Run: f.run}).Sync(Want{}); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		for _, dev := range []string{"vrf-mgmt", " mgmt", " inside ", " outside", " lo"} {
			if strings.Contains(c+" ", dev+" ") {
				t.Fatalf("touched %s: %s", dev, c)
			}
		}
	}
	if len(f.calls) != 5 { // inside.20, inside.30, inside.99, then vrf-blue, vrf-old
		t.Fatalf("an empty Want should remove only owned devices: %v", f.calls)
	}
}

func TestNeighbors(t *testing.T) {
	e := Exec{Run: func(args ...string) ([]byte, error) {
		if got := strings.Join(args, " "); got != "-4 -j neigh show" {
			t.Fatalf("args %q", got)
		}
		return []byte(`[{"dst":"192.168.1.1","dev":"outside","lladdr":"02:00:5e:10:00:01","state":["REACHABLE"]},
			{"dst":"10.10.1.50","dev":"inside","state":["FAILED"]}]`), nil
	}}
	nb, err := e.Neighbors()
	if err != nil {
		t.Fatal(err)
	}
	want := []Neighbor{{"192.168.1.1", "outside", "02:00:5e:10:00:01", "REACHABLE"}, {"10.10.1.50", "inside", "", "FAILED"}}
	if len(nb) != 2 || nb[0] != want[0] || nb[1] != want[1] {
		t.Fatalf("got %+v", nb)
	}
}

const kernelBonds = `[
 {"ifname":"inside","flags":["UP"]},
 {"ifname":"nic3","flags":["UP"]},
 {"ifname":"nic4","flags":[]},
 {"ifname":"nic5","flags":["UP"]},
 {"ifname":"nic6","flags":["UP"],"master":"lag9"},
 {"ifname":"lag9","flags":["UP"],"linkinfo":{"info_kind":"bond","info_data":{"mode":"active-backup"}}}
]`

const kernelBondsAfter = `[
 {"ifname":"nic3","flags":["UP"],"master":"lag1"},
 {"ifname":"nic4","flags":["UP"],"master":"lag1"},
 {"ifname":"lag1","flags":["UP"],"linkinfo":{"info_kind":"bond","info_data":{"mode":"active-backup","primary":"nic3"}}}
]`

// seqIP answers each "addr show" with the next listing (the last repeats).
type seqIP struct {
	shows []string
	calls []string
}

func (f *seqIP) run(args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	if strings.HasPrefix(line, "-j -d addr show") {
		s := f.shows[0]
		if len(f.shows) > 1 {
			f.shows = f.shows[1:]
		}
		return []byte(s), nil
	}
	f.calls = append(f.calls, line)
	return nil, nil
}

func TestSyncBonds(t *testing.T) {
	f := &seqIP{shows: []string{kernelBonds, kernelBondsAfter}}
	states, err := Exec{Run: f.run}.Sync(Want{
		Bonds: []Bond{{Name: "lag1", Mode: "active-backup", Members: []string{"nic3", "nic4", "nic7"}, Primary: "nic3", Addr: "10.40.0.1/24"}},
		VLANs: []VLAN{{Name: "lag1.30", Parent: "lag1", ID: 30, Addr: "10.41.0.1/24"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"link del lag9",      // a bond the config no longer has
		"link set nic5 down", // spare extra NICs go down
		"link set nic6 down", // released from lag9, now spare
		"link add lag1 type bond mode active-backup miimon 100 fail_over_mac active",
		"link set nic3 down", "link set nic3 master lag1", "link set nic3 up",
		"link set nic4 down", "link set nic4 master lag1", "link set nic4 up",
		"link set lag1 type bond primary nic3",
		"addr add 10.40.0.1/24 dev lag1",
		"link set lag1 up",
		"link add link lag1 name lag1.30 type vlan id 30", // after the bond, read again
		"addr add 10.41.0.1/24 dev lag1.30",
		"link set lag1.30 up",
	}
	if strings.Join(f.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(f.calls, "\n"), strings.Join(want, "\n"))
	}
	if len(states) != 2 || states[0].Kind != "bond" || states[0].OK || !strings.Contains(states[0].Error, "nic7 doesn't exist") || !states[1].OK {
		t.Fatalf("states %+v", states)
	}
}

func TestSyncBondSteady(t *testing.T) {
	f := &seqIP{shows: []string{`[
 {"ifname":"nic3","flags":["UP"],"master":"lag1"},
 {"ifname":"nic4","flags":["UP"],"master":"lag1"},
 {"ifname":"nic5","flags":[]},
 {"ifname":"lag1","flags":["UP"],"linkinfo":{"info_kind":"bond","info_data":{"mode":"active-backup"}},
  "addr_info":[{"family":"inet","local":"10.40.0.1","prefixlen":24,"scope":"global"}]}
]`}}
	states, err := Exec{Run: f.run}.Sync(Want{Bonds: []Bond{{Name: "lag1", Mode: "active-backup", Members: []string{"nic3", "nic4"}, Addr: "10.40.0.1/24"}}})
	if err != nil || len(f.calls) != 0 || len(states) != 1 || !states[0].OK {
		t.Fatalf("a bond already in place changed: calls %q, states %+v, %v", f.calls, states, err)
	}
	// A member dropped from the config leaves the bond and goes down.
	f = &seqIP{shows: f.shows}
	if _, err := (Exec{Run: f.run}).Sync(Want{Bonds: []Bond{{Name: "lag1", Mode: "active-backup", Members: []string{"nic3", "nic5"}, Addr: "10.40.0.1/24"}}}); err != nil {
		t.Fatal(err)
	}
	if want := "link set nic4 nomaster\nlink set nic4 down\nlink set nic5 down\nlink set nic5 master lag1\nlink set nic5 up"; strings.Join(f.calls, "\n") != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(f.calls, "\n"), want)
	}
}

func TestReadBond(t *testing.T) {
	root := t.TempDir()
	w := func(p, v string) {
		p = root + "/class/net/" + p
		if err := os.MkdirAll(p[:strings.LastIndex(p, "/")], 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(p, []byte(v+"\n"), 0o644)
	}
	w("lag1/bonding/mode", "active-backup 1")
	w("lag1/bonding/active_slave", "nic4")
	w("lag1/bonding/slaves", "nic3 nic4")
	w("nic3/bonding_slave/mii_status", "down")
	w("nic3/bonding_slave/link_failure_count", "2")
	w("nic4/bonding_slave/mii_status", "up")
	w("nic4/bonding_slave/link_failure_count", "0")
	st := ReadBond(root, "lag1")
	want := BondStatus{Name: "lag1", Mode: "active-backup", Active: "nic4", Members: []BondMember{
		{Name: "nic3", Link: "down", Failures: 2}, {Name: "nic4", Link: "up", Active: true},
	}}
	if !reflect.DeepEqual(st, want) {
		t.Fatalf("got %+v\nwant %+v", st, want)
	}
	if st := ReadBond(root, "lag2"); st.Error == "" {
		t.Fatal("a missing bond reads without an error")
	}
}

// kernelPrimary is lag1 in place, the kernel still preferring nic3.
const kernelPrimary = `[
 {"ifname":"nic3","flags":["UP"],"master":"lag1"},
 {"ifname":"nic4","flags":["UP"],"master":"lag1"},
 {"ifname":"lag1","flags":["UP"],"linkinfo":{"info_kind":"bond","info_data":{"mode":"active-backup","primary":"nic3"}},
  "addr_info":[{"family":"inet","local":"10.40.0.1","prefixlen":24,"scope":"global"}]}
]`

func TestSyncBondPrimaryRemoved(t *testing.T) {
	sys := t.TempDir()
	p := filepath.Join(sys, "lag1", "bonding", "primary")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("nic3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &seqIP{shows: []string{kernelPrimary}}
	want := Want{Bonds: []Bond{{Name: "lag1", Mode: "active-backup", Members: []string{"nic3", "nic4"}, Addr: "10.40.0.1/24"}}}
	states, err := Exec{Run: f.run, SysNet: sys}.Sync(want)
	if err != nil || len(states) != 1 || !states[0].OK {
		t.Fatalf("states %+v, %v", states, err)
	}
	if b, _ := os.ReadFile(p); strings.TrimSpace(string(b)) != "" {
		t.Fatalf("primary still %q", b)
	}
	if len(f.calls) != 0 { // membership, mode and address stay as they are
		t.Fatalf("clearing the primary changed more: %q", f.calls)
	}
}

func TestSyncBondPrimaryClearFails(t *testing.T) {
	f := &seqIP{shows: []string{kernelPrimary}}
	want := Want{Bonds: []Bond{{Name: "lag1", Mode: "active-backup", Members: []string{"nic3", "nic4"}, Addr: "10.40.0.1/24"}}}
	states, err := Exec{Run: f.run, SysNet: filepath.Join(t.TempDir(), "missing")}.Sync(want)
	if err != nil || len(states) != 1 || states[0].OK || !strings.Contains(states[0].Error, "clearing primary nic3") {
		t.Fatalf("a failed clear must be reported: states %+v, %v", states, err)
	}
}

func TestSyncBondPrimaryKept(t *testing.T) {
	// The config still names nic3: nothing to do, sysfs untouched.
	f := &seqIP{shows: []string{kernelPrimary}}
	want := Want{Bonds: []Bond{{Name: "lag1", Mode: "active-backup", Members: []string{"nic3", "nic4"}, Primary: "nic3", Addr: "10.40.0.1/24"}}}
	states, err := Exec{Run: f.run, SysNet: filepath.Join(t.TempDir(), "missing")}.Sync(want)
	if err != nil || len(f.calls) != 0 || len(states) != 1 || !states[0].OK {
		t.Fatalf("calls %q, states %+v, %v", f.calls, states, err)
	}
}

// An extra NIC the config uses on its own: out of any bond, its address,
// up; the unused one stays down. Already in place: nothing to do.
func TestSyncStandaloneNIC(t *testing.T) {
	f := &seqIP{shows: []string{`[
 {"ifname":"nic5","flags":[],"master":"lag9"},
 {"ifname":"nic6","flags":["UP"]}
]`}}
	states, err := Exec{Run: f.run}.Sync(Want{NICs: []NIC{{Name: "nic5", Addr: "10.50.0.1/24"}, {Name: "nic8"}}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"link set nic6 down", // unused
		"link set nic5 nomaster",
		"addr add 10.50.0.1/24 dev nic5",
		"link set nic5 up",
	}
	if strings.Join(f.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(f.calls, "\n"), strings.Join(want, "\n"))
	}
	if len(states) != 2 || states[0].Kind != "nic" || !states[0].OK || states[1].OK || !strings.Contains(states[1].Error, "nic8 doesn't exist") {
		t.Fatalf("states %+v", states)
	}
	steady := &seqIP{shows: []string{`[{"ifname":"nic5","flags":["UP"],"addr_info":[{"family":"inet","local":"10.50.0.1","prefixlen":24,"scope":"global"}]}]`}}
	if _, err := (Exec{Run: steady.run}).Sync(Want{NICs: []NIC{{Name: "nic5", Addr: "10.50.0.1/24"}}}); err != nil || len(steady.calls) != 0 {
		t.Fatalf("a NIC already in place changed: %q %v", steady.calls, err)
	}
}

// Addresses left on an extra NIC from earlier use on its own go when it
// becomes a bond member or unused; otherwise its connected route takes the
// bond's traffic.
func TestSyncFlushesStaleNICAddresses(t *testing.T) {
	addr := `"addr_info":[{"family":"inet","local":"192.168.149.11","prefixlen":24,"scope":"global"}]`
	f := &seqIP{shows: []string{`[
 {"ifname":"nic3","flags":["UP"],"master":"lag1",` + addr + `},
 {"ifname":"nic4","flags":["UP"],"master":"lag1"},
 {"ifname":"nic5","flags":[],` + addr + `},
 {"ifname":"lag1","flags":["UP"],"linkinfo":{"info_kind":"bond","info_data":{"mode":"active-backup"}},` + addr + `}
]`}}
	if _, err := (Exec{Run: f.run}).Sync(Want{Bonds: []Bond{{Name: "lag1", Mode: "active-backup", Members: []string{"nic3", "nic4"}, Addr: "192.168.149.11/24"}}}); err != nil {
		t.Fatal(err)
	}
	if want := "addr flush dev nic3 scope global\naddr flush dev nic5 scope global"; strings.Join(f.calls, "\n") != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(f.calls, "\n"), want)
	}
}
