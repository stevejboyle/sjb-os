package lldp

import (
	"os"
	"strings"
	"testing"

	"github.com/stevejboyle/sjb-os/internal/config"
)

func TestCompile(t *testing.T) {
	cfg := &config.Config{
		System:     config.System{Hostname: "fw1", MgmtInterface: "mgmt"},
		Interfaces: []config.Interface{{Name: "mgmt"}, {Name: "inside", Zone: "users"}, {Name: "lag1"}, {Name: "lag1.30", Zone: "dmz"}},
		Bonds:      []config.Bond{{Name: "lag1", Members: []string{"nic3", "nic4"}}},
	}
	if got := Compile(cfg, "0.9.20-r01"); got != "" {
		t.Fatalf("LLDP off compiled to %q", got)
	}
	cfg.LLDP = config.LLDP{Enabled: "on", Mode: "rx-only"}
	got := Compile(cfg, "0.9.20-r01")
	want := `# SJB-OS LLDP: written by ngfwd from the running config. Don't edit:
# changes are overwritten at the next commit (set lldp ... in the CLI).
configure system hostname "fw1"
configure system description "SJB-OS 0.9.20-r01"
configure system platform "SJB-OS"
configure system interface pattern inside,nic3,nic4
configure system ip management pattern mgmt
configure lldp portidsubtype ifname
configure lldp status rx-only
`
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// testdata/neighbors-json0.json is real lldpcli 1.0.18 output (Debian 13):
// lldpd on veth vb hearing a peer whose hostname is peer-sw.
func TestParseNeighbors(t *testing.T) {
	data, err := os.ReadFile("testdata/neighbors-json0.json")
	if err != nil {
		t.Fatal(err)
	}
	ns, err := ParseNeighbors(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(ns) != 1 {
		t.Fatalf("%d neighbours: %+v", len(ns), ns)
	}
	n := ns[0]
	if n.Interface != "vb" || n.SystemName != "peer-sw" || n.SystemDescr != "Test switch" || n.ChassisID == "" || n.PortDescr != "va" || n.TTL == 0 || !strings.Contains(strings.Join(n.MgmtAddrs, " "), "10.9.0.1") {
		t.Fatalf("neighbour %+v", n)
	}
	if ns, err := ParseNeighbors([]byte(`{"lldp":[{}]}`)); err != nil || len(ns) != 0 {
		t.Fatalf("no neighbours: %+v %v", ns, err)
	}
}
