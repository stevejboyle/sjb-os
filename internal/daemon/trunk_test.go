package daemon

import (
	"testing"

	"github.com/stevejboyle/sjb-os/internal/config"
	"github.com/stevejboyle/sjb-os/internal/nicaddr"
)

func TestWantedNICsTrunk(t *testing.T) {
	cfg := &config.Config{
		System: config.System{MgmtInterface: "mgmt"},
		Interfaces: []config.Interface{
			{Name: "mgmt"},
			{Name: "inside"}, // trunk
			{Name: "inside.150", Zone: "inside", Address: "192.168.150.1/24"},
			{Name: "outside", Zone: "outside", Address: "192.168.149.254/24"},
		},
	}
	got := wantedNICs(cfg)
	if got["inside"] != nicaddr.TrunkOnly || got["outside"] != "192.168.149.254/24" || len(got) != 2 {
		t.Errorf("wantedNICs = %v", got)
	}
}

// wg0's address is netdev's (with the tunnel), never networkd's: nicaddr
// would warn on every commit that it doesn't manage it.
func TestWantedNICsWireGuard(t *testing.T) {
	cfg := &config.Config{
		System: config.System{MgmtInterface: "mgmt"},
		Interfaces: []config.Interface{
			{Name: "mgmt"},
			{Name: "outside", Zone: "outside", Address: "203.0.113.2/24"},
			{Name: "wg0", Zone: "vpn", Address: "10.99.0.1/24"},
		},
	}
	if got := wantedNICs(cfg); len(got) != 1 || got["outside"] == "" {
		t.Errorf("wantedNICs = %v", got)
	}
}
