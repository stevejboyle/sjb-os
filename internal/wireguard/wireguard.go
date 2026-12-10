// Package wireguard is WireGuard remote access: keys, the client configs
// users' devices import, the server config `wg syncconf` loads, and the
// peer state `wg show dump` reports. The device itself (wg0) is created
// and synced by internal/netdev.
package wireguard

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/stevejboyle/sjb-os/internal/config"
)

// KeyDir holds the server's private key on the appliance.
const KeyDir = "/etc/ngfw/wireguard"

// ServerKeyFile is the server key's file name in KeyDir.
const ServerKeyFile = config.WireGuardDevice + ".key"

// Keepalive is the PersistentKeepalive client configs carry, so NAT in
// front of a client keeps the tunnel open.
const Keepalive = 25

// ConnectedWithin: a peer whose latest handshake is this recent is
// connected (WireGuard re-handshakes every 2 minutes while traffic flows).
const ConnectedWithin = 3 * time.Minute

// Key is a WireGuard (X25519) key.
type Key [32]byte

// String is the key in base64, as WireGuard writes it.
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// ParseKey reads a base64 key.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return k, errors.New("not a WireGuard key (44 characters of base64)")
	}
	copy(k[:], b)
	return k, nil
}

// GenerateKey makes a private key, clamped as `wg genkey` does.
func GenerateKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return k, err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k, nil
}

// PublicKey is the public key of a private key (`wg pubkey`).
func PublicKey(priv Key) (Key, error) {
	var pub Key
	pk, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return pub, err
	}
	copy(pub[:], pk.PublicKey().Bytes())
	return pub, nil
}

// LoadServerKey reads the server's private key from dir.
func LoadServerKey(dir string) (Key, error) {
	b, err := os.ReadFile(filepath.Join(dir, ServerKeyFile))
	if err != nil {
		return Key{}, err
	}
	k, err := ParseKey(string(b))
	if err != nil {
		return Key{}, fmt.Errorf("%s: %w", filepath.Join(dir, ServerKeyFile), err)
	}
	return k, nil
}

// EnsureServerKey returns the server's private key, making one (0600, in a
// 0700 directory) the first time.
func EnsureServerKey(dir string) (Key, bool, error) {
	k, err := LoadServerKey(dir)
	if err == nil {
		return k, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return Key{}, false, err
	}
	k, err = GenerateKey()
	if err != nil {
		return Key{}, false, err
	}
	return k, true, SaveServerKey(dir, k)
}

// SaveServerKey writes the server key atomically.
func SaveServerKey(dir string, k Key) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	return writeSecret(filepath.Join(dir, ServerKeyFile), []byte(k.String()+"\n"))
}

func writeSecret(path string, data []byte) error {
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
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Client is what a device's config needs.
type Client struct {
	// PrivateKey is empty when the user made the key pair; the config then
	// has a placeholder to fill in.
	PrivateKey string
	Address    netip.Addr
	DNS        []string
	ServerKey  Key
	Endpoint   string
	AllowedIPs []netip.Prefix
}

// PrivateKeyPlaceholder stands in a client config for a key the user keeps.
const PrivateKeyPlaceholder = "<your device's private key>"

// ClientConfig renders a wg-quick style config the WireGuard apps import.
func ClientConfig(c Client) string {
	var b strings.Builder
	priv := c.PrivateKey
	if priv == "" {
		priv = PrivateKeyPlaceholder
	}
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", priv)
	fmt.Fprintf(&b, "Address = %s/32\n", c.Address)
	if len(c.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(c.DNS, ", "))
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", c.ServerKey)
	allowed := make([]string, len(c.AllowedIPs))
	for i, p := range c.AllowedIPs {
		allowed[i] = p.String()
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
	fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", Keepalive)
	return b.String()
}

// Peer is one peer in the server config.
type Peer struct {
	PublicKey string
	Address   netip.Addr
}

// ServerConfig renders the config `wg syncconf` loads (wg's own format,
// not wg-quick's: no Address or DNS). The private key is read from
// keyPath by the caller and passed in.
func ServerConfig(priv Key, port int, peers []Peer) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", priv)
	fmt.Fprintf(&b, "ListenPort = %d\n", port)
	for _, p := range peers {
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		fmt.Fprintf(&b, "AllowedIPs = %s/32\n", p.Address)
	}
	return b.String()
}

// WriteServerConfig writes the server config (0600) for wg syncconf.
func WriteServerConfig(path string, data string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeSecret(path, []byte(data))
}

// PeerState is one peer as `wg show <dev> dump` reports it.
type PeerState struct {
	PublicKey     string
	Endpoint      string // "" when the peer has never connected
	AllowedIPs    []string
	LastHandshake time.Time // zero: never
	RxBytes       uint64
	TxBytes       uint64
}

// Connected reports whether the peer's latest handshake is recent.
func (p PeerState) Connected(now time.Time) bool {
	return !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) < ConnectedWithin
}

// ParseDump reads `wg show <dev> dump`: the interface's line (private key,
// public key, port, fwmark), then one line per peer (public key, preshared
// key, endpoint, allowed ips, latest handshake, rx, tx, keepalive), tab
// separated.
func ParseDump(out string) (serverPub string, peers []PeerState, err error) {
	sc := bufio.NewScanner(strings.NewReader(out))
	first := true
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if first {
			first = false
			if len(f) != 4 {
				return "", nil, fmt.Errorf("wg dump: interface line has %d fields", len(f))
			}
			serverPub = f[1]
			continue
		}
		if len(f) != 8 {
			return "", nil, fmt.Errorf("wg dump: peer line has %d fields", len(f))
		}
		p := PeerState{PublicKey: f[0]}
		if f[2] != "(none)" {
			p.Endpoint = f[2]
		}
		if f[3] != "(none)" && f[3] != "" {
			p.AllowedIPs = strings.Split(f[3], ",")
		}
		hs, err1 := strconv.ParseInt(f[4], 10, 64)
		rx, err2 := strconv.ParseUint(f[5], 10, 64)
		tx, err3 := strconv.ParseUint(f[6], 10, 64)
		if err := errors.Join(err1, err2, err3); err != nil {
			return "", nil, fmt.Errorf("wg dump: peer %s: %w", f[0], err)
		}
		if hs > 0 {
			p.LastHandshake = time.Unix(hs, 0)
		}
		p.RxBytes, p.TxBytes = rx, tx
		peers = append(peers, p)
	}
	if first {
		return "", nil, errors.New("wg dump: empty output")
	}
	return serverPub, peers, sc.Err()
}

// ClientFor builds a peer's client config inputs from the config.
func ClientFor(c *config.Config, peer config.WireGuardPeer, privateKey string, serverKey Key) (Client, error) {
	addr, err := netip.ParseAddr(peer.Address)
	if err != nil {
		return Client{}, fmt.Errorf("peer %s: address %q: %w", peer.Name, peer.Address, err)
	}
	nets, err := c.WireGuardNetworks()
	if err != nil {
		return Client{}, err
	}
	if !c.WireGuard.FullTunnel {
		// The firewall's own tunnel address, so clients can ping it.
		if sub, ok := c.WireGuardSubnet(); ok {
			nets = append(nets, netip.PrefixFrom(sub.Addr(), 32))
		}
	}
	ep := c.WireGuard.EndpointOf()
	if ep == "" {
		return Client{}, errors.New("set wireguard endpoint first: the address or name clients connect to")
	}
	return Client{
		PrivateKey: privateKey,
		Address:    addr,
		DNS:        c.WireGuard.DNS,
		ServerKey:  serverKey,
		Endpoint:   ep,
		AllowedIPs: nets,
	}, nil
}
