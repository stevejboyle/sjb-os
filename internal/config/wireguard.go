package config

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// WireGuardDevice is the remote-access tunnel's interface. It is listed
// under interfaces like a bond (a zone and the tunnel's own address).
const WireGuardDevice = "wg0"

// WireGuardDefaultPort is the UDP port the tunnel listens on unless set.
const WireGuardDefaultPort = 51820

// WireGuard is remote access over WireGuard: one tunnel (wg0) that users'
// devices (peers) connect to.
type WireGuard struct {
	// Enabled: "on" brings up wg0 and opens its port; off (also when unset)
	// removes it.
	Enabled string `yaml:"enabled,omitempty" json:"enabled"`
	// ListenInterface is where clients connect from (default outside).
	ListenInterface string `yaml:"listen_interface,omitempty" json:"listen_interface"`
	// Port is the UDP port (default 51820).
	Port int `yaml:"port,omitempty" json:"port"`
	// Endpoint is what client configs connect to: a host name or IPv4
	// address, with an optional :port (default: Port).
	Endpoint string `yaml:"endpoint,omitempty" json:"endpoint"`
	// Networks are what clients send through the tunnel (split tunnel):
	// prefixes, or address and static group names.
	Networks []string `yaml:"networks,omitempty" json:"networks"`
	// FullTunnel sends all of a client's traffic through the firewall
	// (0.0.0.0/0); Networks is then ignored.
	FullTunnel bool `yaml:"full_tunnel,omitempty" json:"full_tunnel"`
	// DNS servers written into client configs.
	DNS []string `yaml:"dns,omitempty" json:"dns"`
}

// WireGuardPeer is one device allowed to connect to wg0. Peers are a
// top-level list (wireguard_peers), so configure mode can name them.
type WireGuardPeer struct {
	Name string `yaml:"name" json:"name"`
	// User is the SJB-OS user the device belongs to. While it's connected,
	// its tunnel address carries the tags vpn and vpn-user.<user>.
	User      string `yaml:"user" json:"user"`
	PublicKey string `yaml:"public_key" json:"public_key"`
	// Address is the device's tunnel address, inside wg0's subnet.
	Address  string `yaml:"address" json:"address"`
	Disabled bool   `yaml:"disabled,omitempty" json:"disabled"`
}

// On reports whether the tunnel runs.
func (w WireGuard) On() bool { return w.Enabled == "on" }

// ListenOf is the listen interface, defaulted.
func (w WireGuard) ListenOf() string {
	if w.ListenInterface == "" {
		return "outside"
	}
	return w.ListenInterface
}

// PortOf is the UDP port, defaulted.
func (w WireGuard) PortOf() int {
	if w.Port == 0 {
		return WireGuardDefaultPort
	}
	return w.Port
}

// EndpointOf is the endpoint client configs use, with a port.
func (w WireGuard) EndpointOf() string {
	if w.Endpoint == "" {
		return ""
	}
	if strings.Contains(w.Endpoint, ":") {
		return w.Endpoint
	}
	return w.Endpoint + ":" + strconv.Itoa(w.PortOf())
}

// WireGuardPeer finds a peer by name.
func (c *Config) WireGuardPeer(name string) (WireGuardPeer, bool) {
	for _, p := range c.WireGuardPeers {
		if p.Name == name {
			return p, true
		}
	}
	return WireGuardPeer{}, false
}

// WireGuardTag is the tag every connected peer's address carries.
const WireGuardTag = "vpn"

// WireGuardUserTag is the tag a connected peer's address carries for its
// user.
func WireGuardUserTag(user string) string { return "vpn-user." + user }

// WireGuardSubnet is wg0's subnet from the interfaces list.
func (c *Config) WireGuardSubnet() (netip.Prefix, bool) {
	for _, in := range c.Interfaces {
		if in.Name == WireGuardDevice {
			p, err := netip.ParsePrefix(in.Address)
			if err != nil {
				return netip.Prefix{}, false
			}
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// WireGuardNetworks resolves what clients send through the tunnel:
// 0.0.0.0/0 for a full tunnel, else the listed prefixes, addresses and
// static groups, in order, without duplicates.
func (c *Config) WireGuardNetworks() ([]netip.Prefix, error) {
	if c.WireGuard.FullTunnel {
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil
	}
	var out []netip.Prefix
	add := func(p netip.Prefix) {
		p = p.Masked()
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, n := range c.WireGuard.Networks {
		ps, err := c.resolveNet(n)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			add(p)
		}
	}
	return out, nil
}

func (c *Config) resolveNet(n string) ([]netip.Prefix, error) {
	if p, ok := parseHostOrPrefix(n); ok {
		return []netip.Prefix{p}, nil
	}
	for _, a := range c.Addresses {
		if a.Name == n {
			if p, ok := parseHostOrPrefix(a.CIDR); ok {
				return []netip.Prefix{p}, nil
			}
			return nil, fmt.Errorf("address %q has no usable prefix", n)
		}
	}
	for _, g := range c.AddressGroups {
		if g.Name != n {
			continue
		}
		if g.Tag != "" {
			return nil, fmt.Errorf("group %q is a tag group; clients need fixed networks", n)
		}
		var out []netip.Prefix
		for _, m := range g.Static {
			if _, ok := CountryCode(m); ok {
				return nil, fmt.Errorf("group %q holds countries; clients need fixed networks", n)
			}
			ps, err := c.resolveNet(m)
			if err != nil {
				return nil, err
			}
			out = append(out, ps...)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%q is not a prefix, address or static group", n)
}

func parseHostOrPrefix(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		return p, true
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}
	return netip.Prefix{}, false
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// splitEndpoint checks host[:port].
func splitEndpoint(s string) (host string, port int, err error) {
	host = s
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		host = s[:i]
		port, err = strconv.Atoi(s[i+1:])
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", s)
		}
	}
	if a, aerr := netip.ParseAddr(host); aerr == nil {
		if !a.Is4() {
			return "", 0, fmt.Errorf("%q: IPv4 only", s)
		}
		return host, port, nil
	}
	if len(host) > 253 || !hostRE.MatchString(host) {
		return "", 0, fmt.Errorf("%q is not a host name or IPv4 address", s)
	}
	return host, port, nil
}

// ValidWireGuardKey reports whether s is a WireGuard key: 32 bytes, base64.
func ValidWireGuardKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

var peerNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

func (v *validator) wireguard(c *Config) {
	w := c.WireGuard
	switch w.Enabled {
	case "", "on", "off":
	default:
		v.add("wireguard.enabled", "must be on or off, got %q", w.Enabled)
	}
	var wg *Interface
	for i := range c.Interfaces {
		in := &c.Interfaces[i]
		if in.Name == WireGuardDevice {
			wg = in
		}
		if parent, _, vlan := ParseVLAN(in.Name); vlan && parent == WireGuardDevice {
			v.add(fmt.Sprintf("interfaces[%d] %q", i, in.Name), "VLANs can't be on the WireGuard tunnel")
		}
	}
	for i, b := range c.Bonds {
		if b.Name == WireGuardDevice {
			v.add(fmt.Sprintf("bonds[%d] %q", i, b.Name), "%s is the WireGuard tunnel's name", WireGuardDevice)
		}
	}
	if !w.On() {
		if wg != nil {
			v.add("interfaces "+strconv.Quote(WireGuardDevice), "%s is the WireGuard tunnel; turn WireGuard on (set wireguard enabled on) or remove the interface", WireGuardDevice)
		}
		// Peers may stay in an off config; they are still checked below.
	}
	var subnet netip.Prefix
	if w.On() {
		switch {
		case wg == nil:
			v.add("wireguard", "add the tunnel under interfaces: set interface %s zone <zone> address <address/prefix>, e.g. 10.99.0.1/24", WireGuardDevice)
		case wg.Zone == "":
			v.add("interfaces "+strconv.Quote(WireGuardDevice), "the WireGuard tunnel needs a zone")
		case wg.Address == "":
			v.add("interfaces "+strconv.Quote(WireGuardDevice), "the WireGuard tunnel needs an address (the firewall's own, e.g. 10.99.0.1/24)")
		case wg.VRFOf() != VRFDefault:
			v.add("interfaces "+strconv.Quote(WireGuardDevice), "the WireGuard tunnel stays in the default VRF")
		}
	}
	if wg != nil {
		if p, err := netip.ParsePrefix(wg.Address); err == nil && p.Addr().Is4() {
			subnet = p
			if p.Bits() > 30 {
				v.add("interfaces "+strconv.Quote(WireGuardDevice), "the tunnel's subnet is too small for peers (at most /30)")
			}
		}
	}
	listen := w.ListenOf()
	// Checked only while it's on: turning WireGuard off and deleting the
	// interface it listened on, in one commit, must work. The setting is
	// checked again when it's turned back on.
	if w.On() {
		var li *Interface
		for i := range c.Interfaces {
			if c.Interfaces[i].Name == listen {
				li = &c.Interfaces[i]
			}
		}
		switch {
		case listen == c.System.MgmtInterface:
			v.add("wireguard.listen_interface", "clients can't connect on the management interface")
		case listen == WireGuardDevice:
			v.add("wireguard.listen_interface", "the tunnel can't listen on itself")
		case li == nil:
			v.add("wireguard.listen_interface", "%q is not an interface in the config", listen)
		case li.Zone == "":
			v.add("wireguard.listen_interface", "%q has no zone", listen)
		case li.VRFOf() != VRFDefault:
			v.add("wireguard.listen_interface", "%q is in vrf %s; the tunnel listens in the default VRF only", listen, li.VRFOf())
		}
	}
	if w.Port != 0 && (w.Port < 1 || w.Port > 65535) {
		v.add("wireguard.port", "must be 1-65535, got %d", w.Port)
	}
	for i, n := range c.NAT {
		if n.Type != "port-forward" || n.Protocol != "udp" || n.Interface != listen || !w.On() {
			continue
		}
		if portIn(n.PublicPort, w.PortOf()) {
			v.add(fmt.Sprintf("nat[%d] %q", i, n.Name), "forwards udp %d on %s, which WireGuard listens on", w.PortOf(), listen)
		}
	}
	if w.Endpoint != "" {
		if _, _, err := splitEndpoint(w.Endpoint); err != nil {
			v.add("wireguard.endpoint", "%v", err)
		}
	} else if len(c.WireGuardPeers) > 0 && w.On() {
		v.add("wireguard.endpoint", "required: the address or host name clients connect to (e.g. your public IP or vpn.example.com)")
	}
	if !w.FullTunnel {
		for _, n := range w.Networks {
			if _, err := c.resolveNet(n); err != nil {
				v.add("wireguard.networks", "%v", err)
			}
		}
		if w.On() && len(w.Networks) == 0 {
			v.add("wireguard.networks", "list the networks clients reach through the tunnel (e.g. 10.10.1.0/24), or set full_tunnel")
		}
	}
	for i, d := range w.DNS {
		if a, err := netip.ParseAddr(d); err != nil || !a.Is4() {
			v.add(fmt.Sprintf("wireguard.dns[%d]", i), "%q is not an IPv4 address", d)
		}
	}
	names := map[string]bool{}
	keys := map[string]string{}
	addrs := map[netip.Addr]string{}
	for i, p := range c.WireGuardPeers {
		path := fmt.Sprintf("wireguard_peers[%d] %q", i, p.Name)
		switch {
		case p.Name == "":
			v.add(path, "name required")
		case !peerNameRE.MatchString(p.Name):
			v.add(path, "invalid name (letters, digits, _ . and -)")
		case names[p.Name]:
			v.add(path, "duplicate peer")
		}
		names[p.Name] = true
		if p.User == "" {
			v.add(path, "user required: the SJB-OS user the device belongs to")
		}
		switch {
		case !ValidWireGuardKey(p.PublicKey):
			v.add(path, "public_key must be a WireGuard key (44 characters of base64)")
		case keys[p.PublicKey] != "":
			v.add(path, "public_key is already peer %q's", keys[p.PublicKey])
		default:
			keys[p.PublicKey] = p.Name
		}
		a, err := netip.ParseAddr(p.Address)
		switch {
		case err != nil || !a.Is4():
			v.add(path, "address must be an IPv4 address in the tunnel's subnet, got %q", p.Address)
		case subnet.IsValid() && !subnet.Masked().Contains(a):
			v.add(path, "address %s is outside the tunnel's subnet %s", a, subnet.Masked())
		case subnet.IsValid() && a == subnet.Addr():
			v.add(path, "address %s is the firewall's own tunnel address", a)
		case subnet.IsValid() && (a == subnet.Masked().Addr() || a == lastAddr(subnet)):
			v.add(path, "address %s is the subnet's network or broadcast address", a)
		case addrs[a] != "":
			v.add(path, "address %s is already peer %q's", a, addrs[a])
		default:
			addrs[a] = p.Name
		}
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	n := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	n |= 1<<(32-p.Bits()) - 1
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// portIn reports whether port is in a port spec such as "443" or "8000-8010".
func portIn(spec string, port int) bool {
	for _, part := range strings.Split(spec, ",") {
		lo, hi, rng := strings.Cut(strings.TrimSpace(part), "-")
		l, err := strconv.Atoi(lo)
		if err != nil {
			continue
		}
		h := l
		if rng {
			if h, err = strconv.Atoi(hi); err != nil {
				continue
			}
		}
		if port >= l && port <= h {
			return true
		}
	}
	return false
}

// NextWireGuardAddress is the first free host address in wg0's subnet after
// the firewall's own.
func (c *Config) NextWireGuardAddress() (netip.Addr, error) {
	sub, ok := c.WireGuardSubnet()
	if !ok {
		return netip.Addr{}, fmt.Errorf("the tunnel (%s) has no address in the config yet", WireGuardDevice)
	}
	used := map[netip.Addr]bool{sub.Addr(): true}
	for _, p := range c.WireGuardPeers {
		if a, err := netip.ParseAddr(p.Address); err == nil {
			used[a] = true
		}
	}
	last := lastAddr(sub)
	for a := sub.Masked().Addr().Next(); a.IsValid() && a != last && sub.Masked().Contains(a); a = a.Next() {
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no free address left in %s", sub.Masked())
}
