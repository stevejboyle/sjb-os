package config

import (
	"slices"
	"strings"
	"testing"
)

const (
	testKey1 = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=" // gitleaks:allow (a test public key, not a secret)
	testKey2 = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=" // gitleaks:allow (a test public key, not a secret)
)

func wgBase() *Config {
	c := base()
	c.Zones = append(c.Zones, Zone{Name: "vpn"})
	c.Interfaces = append(c.Interfaces,
		Interface{Name: "outside", Zone: "internet", Address: "203.0.113.2/24"},
		Interface{Name: "wg0", Zone: "vpn", Address: "10.99.0.1/24"})
	c.WireGuard = WireGuard{
		Enabled:  "on",
		Endpoint: "vpn.example.com",
		Networks: []string{"lan", "192.168.50.0/24"},
		DNS:      []string{"10.0.0.53"},
	}
	c.WireGuardPeers = []WireGuardPeer{
		{Name: "alice-laptop", User: "alice", PublicKey: testKey1, Address: "10.99.0.10"},
		{Name: "bob-phone", User: "bob", PublicKey: testKey2, Address: "10.99.0.11"},
	}
	return c
}

func TestWireGuardValid(t *testing.T) {
	c := wgBase()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.WireGuard.EndpointOf(); got != "vpn.example.com:51820" {
		t.Errorf("endpoint %q", got)
	}
	c.WireGuard.Endpoint = "198.51.100.7:4500"
	if got := c.WireGuard.EndpointOf(); got != "198.51.100.7:4500" {
		t.Errorf("endpoint with port %q", got)
	}
	nets, err := c.WireGuardNetworks()
	if err != nil || len(nets) != 2 || nets[0].String() != "10.0.0.0/24" || nets[1].String() != "192.168.50.0/24" {
		t.Errorf("networks %v %v", nets, err)
	}
	c.WireGuard.FullTunnel = true
	c.WireGuard.Networks = nil
	if err := c.Validate(); err != nil {
		t.Fatalf("full tunnel: %v", err)
	}
	if nets, _ := c.WireGuardNetworks(); len(nets) != 1 || nets[0].String() != "0.0.0.0/0" {
		t.Errorf("full tunnel networks %v", nets)
	}
	// Off, with no wg0 interface and peers kept: valid.
	c = wgBase()
	c.WireGuard.Enabled = "off"
	c.Interfaces = c.Interfaces[:len(c.Interfaces)-1]
	if err := c.Validate(); err != nil {
		t.Fatalf("off with peers kept: %v", err)
	}
	// Off, with wg0 listed, even without an address yet: valid, so the web
	// UI can add the interface before turning WireGuard on.
	c = wgBase()
	c.WireGuard.Enabled = ""
	c.Interfaces[3].Address = ""
	if err := c.Validate(); err != nil {
		t.Fatalf("off with wg0 listed: %v", err)
	}
	// A static group resolves to its members.
	c = wgBase()
	c.WireGuard.Networks = []string{"hosts"}
	if nets, err := c.WireGuardNetworks(); err != nil || len(nets) != 1 || nets[0].String() != "10.0.0.5/32" {
		t.Errorf("group networks %v %v", nets, err)
	}
}

func TestWireGuardInvalid(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*Config)
		want string
	}{
		"enabled":        {func(c *Config) { c.WireGuard.Enabled = "yes" }, "must be on or off"},
		"no wg0":         {func(c *Config) { c.Interfaces = c.Interfaces[:3] }, "add the tunnel under interfaces"},
		"no address":     {func(c *Config) { c.Interfaces[3].Address = "" }, "needs an address"},
		"tiny subnet":    {func(c *Config) { c.Interfaces[3].Address = "10.99.0.1/31" }, "too small"},
		"mgmt listen":    {func(c *Config) { c.WireGuard.ListenInterface = "mgmt0" }, "management interface"},
		"unknown listen": {func(c *Config) { c.WireGuard.ListenInterface = "eth9" }, "not an interface"},
		"port":           {func(c *Config) { c.WireGuard.Port = 70000 }, "1-65535"},
		"endpoint":       {func(c *Config) { c.WireGuard.Endpoint = "bad host!" }, "not a host name"},
		"endpoint port":  {func(c *Config) { c.WireGuard.Endpoint = "vpn.example.com:0" }, "invalid port"},
		"no endpoint":    {func(c *Config) { c.WireGuard.Endpoint = "" }, "endpoint"},
		"no networks":    {func(c *Config) { c.WireGuard.Networks = nil }, "full_tunnel"},
		"tag network":    {func(c *Config) { c.WireGuard.Networks = []string{"quarantine"} }, "tag group"},
		"bad network":    {func(c *Config) { c.WireGuard.Networks = []string{"nowhere"} }, "not a prefix"},
		"dns":            {func(c *Config) { c.WireGuard.DNS = []string{"dns.example.com"} }, "not an IPv4"},
		"peer name":      {func(c *Config) { c.WireGuardPeers[0].Name = "a b" }, "invalid name"},
		"dup peer":       {func(c *Config) { c.WireGuardPeers[1].Name = "alice-laptop" }, "duplicate peer"},
		"no user":        {func(c *Config) { c.WireGuardPeers[0].User = "" }, "user required"},
		"bad key":        {func(c *Config) { c.WireGuardPeers[0].PublicKey = "abc" }, "public_key"},
		"dup key":        {func(c *Config) { c.WireGuardPeers[1].PublicKey = testKey1 }, "already peer"},
		"outside subnet": {func(c *Config) { c.WireGuardPeers[0].Address = "10.98.0.10" }, "outside the tunnel"},
		"own address":    {func(c *Config) { c.WireGuardPeers[0].Address = "10.99.0.1" }, "firewall's own"},
		"broadcast":      {func(c *Config) { c.WireGuardPeers[0].Address = "10.99.0.255" }, "broadcast"},
		"dup address":    {func(c *Config) { c.WireGuardPeers[1].Address = "10.99.0.10" }, "already peer"},
		"vlan on wg0":    {func(c *Config) { c.Interfaces = append(c.Interfaces, Interface{Name: "wg0.5", Zone: "vpn"}) }, "VLANs can't be on"},
		"bond named wg0": {func(c *Config) { c.Bonds = []Bond{{Name: "wg0", Members: []string{"nic3", "nic4"}}} }, "tunnel's name"},
		"port forward clash": {func(c *Config) {
			c.NAT = []NATRule{{Name: "pf", Type: "port-forward", Interface: "outside", Protocol: "udp", PublicPort: "51000-52000", Server: "h1"}}
		}, "WireGuard listens on"},
	} {
		c := wgBase()
		tc.edit(c)
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error with %q", name, err, tc.want)
		}
	}
}

// Off, the settings may name an interface that's gone: turning WireGuard
// off and deleting its listen interface is one commit.
func TestWireGuardOffStaleListen(t *testing.T) {
	c := wgBase()
	c.WireGuard.Enabled = "off"
	c.WireGuard.ListenInterface = "gone"
	c.WireGuardPeers = nil
	c.Interfaces = slices.DeleteFunc(c.Interfaces, func(i Interface) bool { return i.Name == WireGuardDevice })
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestWireGuardNotLLDP(t *testing.T) {
	c := wgBase()
	c.LLDP = LLDP{Enabled: "on"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.LLDPPorts(), " "); got != "eth1 outside" {
		t.Fatalf("default LLDP ports %q include the tunnel", got)
	}
	c.LLDP.Interfaces = []string{"wg0"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "WireGuard tunnel") {
		t.Fatalf("lldp on wg0: %v", err)
	}
}

func TestNextWireGuardAddress(t *testing.T) {
	c := wgBase()
	c.WireGuardPeers[0].Address = "10.99.0.2"
	a, err := c.NextWireGuardAddress()
	if err != nil || a.String() != "10.99.0.3" {
		t.Fatalf("next %v %v", a, err)
	}
	c.Interfaces[3].Address = "10.99.0.1/30" // hosts .1 (firewall), .2
	c.WireGuardPeers = c.WireGuardPeers[:1]
	if _, err := c.NextWireGuardAddress(); err == nil || !strings.Contains(err.Error(), "no free address") {
		t.Fatalf("full subnet: %v", err)
	}
}
