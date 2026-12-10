package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stevejboyle/sjb-os/internal/accounts"
	"github.com/stevejboyle/sjb-os/internal/cliconf"
	"github.com/stevejboyle/sjb-os/internal/config"
	"github.com/stevejboyle/sjb-os/internal/netdev"
	"github.com/stevejboyle/sjb-os/internal/nicaddr"
	"github.com/stevejboyle/sjb-os/internal/wireguard"
)

// wgState is WireGuard remote access's part of the daemon. The wanted
// device (peers whose users are active) is worked out under d.mu at every
// sync; the poll (wg show dump, tags, status) runs without d.mu, so a long
// commit doesn't hold up show vpn.
type wgState struct {
	keyDir string                           // "": WireGuard isn't available
	dump   func(dev string) (string, error) // `wg show <dev> dump`

	mu sync.Mutex
	// out says why each configured peer is left out of the device (its
	// user is disabled or deleted, or it's disabled); the last sync's.
	out map[string]string
	// reg is what the poll registered for each connected peer.
	reg    map[string]wgReg
	peers  []wireguard.PeerState
	polled time.Time
	err    string
	// live is the public key the running tunnel uses, from the last read
	// of wg's dump ("": not read). It differs from the saved key while a
	// new one isn't applied yet.
	live string
}

type wgReg struct {
	addr netip.Addr
	user string
	at   time.Time // last registered or refreshed
}

// wgTagTTL: a connected peer's tags outlive a missed poll or two, and go
// by themselves if ngfwd stops.
const wgTagTTL = 3 * time.Minute

// wgRefresh: how often a connected peer's tags are re-registered.
const wgRefresh = time.Minute

// SetWireGuard sets where the server key lives and how peer state is read.
// Call before Start. Without it, a config that turns WireGuard on is
// refused.
func (d *Daemon) SetWireGuard(keyDir string, dump func(dev string) (string, error)) {
	d.wg.keyDir, d.wg.dump = keyDir, dump
}

// userState says why a user's devices may not connect, or "".
func (d *Daemon) userState(name string) string {
	if d.accounts == nil {
		return ""
	}
	u, err := d.accounts.User(name)
	switch {
	case errors.Is(err, accounts.ErrNotFound):
		return "user " + name + " doesn't exist"
	case err != nil:
		return "user " + name + ": " + err.Error()
	case u.Disabled:
		return "user " + name + " is disabled"
	}
	return ""
}

// wireguardWantLocked works out wg0 from the running config (d.mu held):
// nil when the tunnel is off. Peers whose user is disabled or gone are
// left out, so turning a user off cuts their devices off within one
// resync (10 s), without a commit.
func (d *Daemon) wireguardWantLocked() (*netdev.WireGuard, []string) {
	cfg := d.wantWG
	out := map[string]string{}
	defer func() {
		d.wg.mu.Lock()
		d.wg.out = out
		d.wg.mu.Unlock()
	}()
	if cfg == nil || !cfg.WireGuard.On() {
		return nil, nil
	}
	if d.wg.keyDir == "" {
		return nil, []string{"wireguard: WireGuard isn't available on this system"}
	}
	key, made, err := wireguard.EnsureServerKey(d.wg.keyDir)
	if err != nil {
		return nil, []string{fmt.Sprintf("wireguard: the tunnel is down: server key: %v", err)}
	}
	if made {
		pub, _ := wireguard.PublicKey(key)
		d.log.Info("WireGuard server key made", "public_key", pub.String())
	}
	sub, _ := cfg.WireGuardSubnet()
	var peers []wireguard.Peer
	for _, p := range cfg.WireGuardPeers {
		why := d.userState(p.User)
		if p.Disabled {
			why = "disabled in the config"
		}
		if why != "" {
			out[p.Name] = why
			continue
		}
		a, err := netip.ParseAddr(p.Address)
		if err != nil {
			continue // validation refuses it; never reached
		}
		peers = append(peers, wireguard.Peer{PublicKey: p.PublicKey, Address: a})
	}
	return &netdev.WireGuard{
		Name: config.WireGuardDevice,
		Addr: sub.String(),
		Conf: wireguard.ServerConfig(key, cfg.WireGuard.PortOf(), peers),
	}, nil
}

// checkWireGuard refuses a commit that turns WireGuard on where it can't
// run, or names a user who doesn't exist. The automatic rollback (author
// system) is never refused: such peers are just left out.
func (d *Daemon) checkWireGuard(cfg *config.Config, author string) error {
	if author == "system" {
		return nil
	}
	if cfg.WireGuard.On() && d.wg.keyDir == "" {
		return fmt.Errorf("%w: wireguard: WireGuard isn't available on this system", ErrInvalid)
	}
	if d.accounts == nil {
		return nil
	}
	var errs []error
	for i, p := range cfg.WireGuardPeers {
		if _, err := d.accounts.User(p.User); errors.Is(err, accounts.ErrNotFound) {
			errs = append(errs, fmt.Errorf("wireguard_peers[%d] %q: no user %q (show users lists them)", i, p.Name, p.User))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %v", ErrInvalid, errors.Join(errs...))
	}
	return nil
}

// RunWireGuardPoll reads peer state every 10 s.
func (d *Daemon) RunWireGuardPoll(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d.PollWireGuard()
		}
	}
}

// PollWireGuard reads `wg show wg0 dump`, registers each connected peer's
// tunnel address with the tags vpn and vpn-user.<user>, and unregisters
// peers that went away. It never holds d.mu while wg runs.
func (d *Daemon) PollWireGuard() {
	d.mu.Lock()
	cfg := d.wantWG
	d.mu.Unlock()
	now := d.Now()
	var states []wireguard.PeerState
	var pollErr, live string
	on := cfg != nil && cfg.WireGuard.On() && d.wg.dump != nil
	if on {
		out, err := d.wg.dump(config.WireGuardDevice)
		if err == nil {
			live, states, err = wireguard.ParseDump(out)
		}
		if err != nil {
			pollErr = err.Error()
		}
	}
	byKey := map[string]wireguard.PeerState{}
	for _, s := range states {
		byKey[s.PublicKey] = s
	}

	d.wg.mu.Lock()
	reg := cloneRegs(d.wg.reg)
	out := d.wg.out
	d.wg.mu.Unlock()

	want := map[string]wgReg{}
	endpoint := map[string]string{}
	if on && pollErr == "" {
		for _, p := range cfg.WireGuardPeers {
			s, ok := byKey[p.PublicKey]
			if !ok || out[p.Name] != "" || !s.Connected(now) {
				continue
			}
			a, err := netip.ParseAddr(p.Address)
			if err != nil {
				continue
			}
			want[p.Name] = wgReg{addr: a, user: p.User}
			endpoint[p.Name] = s.Endpoint
		}
	}
	// A failed read keeps registrations as they are: they expire by
	// themselves if the tunnel really is gone.
	if on && pollErr != "" {
		want = reg
	}
	for name, r := range reg {
		if w, ok := want[name]; ok && w.addr == r.addr && w.user == r.user {
			continue
		}
		if err := d.UnregisterTags(r.addr, wgTags(r.user)); err != nil {
			d.log.Warn("VPN tags not removed; they expire in 3 minutes", "peer", name, "err", err)
		}
		delete(reg, name)
		if _, still := want[name]; !still {
			d.log.Info("VPN peer disconnected", "peer", name, "user", r.user, "address", r.addr.String())
		}
	}
	for name, w := range want {
		r, had := reg[name]
		if had && now.Sub(r.at) < wgRefresh {
			continue
		}
		if err := d.registerTags(w.addr, wgTags(w.user), wgTagTTL, !had); err != nil {
			d.log.Warn("VPN tags not registered", "peer", name, "err", err)
			continue
		}
		w.at = now
		reg[name] = w
		if !had {
			d.log.Info("VPN peer connected", "peer", name, "user", w.user, "address", w.addr.String(), "from", endpoint[name])
		}
	}

	d.wg.mu.Lock()
	d.wg.reg = reg
	d.wg.peers, d.wg.polled, d.wg.err, d.wg.live = states, now, pollErr, live
	if !on {
		d.wg.peers, d.wg.polled, d.wg.live = nil, time.Time{}, ""
	}
	d.wg.mu.Unlock()
}

func cloneRegs(m map[string]wgReg) map[string]wgReg {
	out := make(map[string]wgReg, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func wgTags(user string) []string {
	return []string{config.WireGuardTag, config.WireGuardUserTag(user)}
}

// VPNStatus is GET /v1/vpn.
type VPNStatus struct {
	Enabled  bool   `json:"enabled"`
	Listen   string `json:"listen_interface,omitempty"`
	Port     int    `json:"port,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Address  string `json:"address,omitempty"`
	// PublicKey is the saved server key, the one device configs are issued
	// with. KeyPending: the running tunnel still uses another
	// (ActivePublicKey), so new configs won't connect until it's applied.
	PublicKey       string     `json:"public_key,omitempty"`
	KeyPending      bool       `json:"key_pending,omitempty"`
	ActivePublicKey string     `json:"active_public_key,omitempty"`
	Tunnel          string     `json:"tunnel"` // up, down, starting, off
	Error           string     `json:"error,omitempty"`
	Peers           []VPNPeer  `json:"peers"`
	ReadAt          *time.Time `json:"read_at,omitempty"`
	Connected       int        `json:"connected"`
}

// VPNPeer is one device in VPNStatus.
type VPNPeer struct {
	Name          string     `json:"name"`
	User          string     `json:"user"`
	Address       string     `json:"address"`
	State         string     `json:"state"` // connected, idle, left-out
	Why           string     `json:"why,omitempty"`
	Endpoint      string     `json:"endpoint,omitempty"`
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	RxBytes       uint64     `json:"rx_bytes"`
	TxBytes       uint64     `json:"tx_bytes"`
}

// VPN reports the tunnel and its peers from the last poll. It reads the
// running config as published for monitoring, never taking d.mu.
func (d *Daemon) VPN() VPNStatus {
	st := VPNStatus{Tunnel: "off", Peers: []VPNPeer{}}
	cfg := d.metrics.running.Load()
	if cfg == nil {
		return st
	}
	w := cfg.WireGuard
	st.Enabled = w.On()
	if st.Enabled {
		st.Listen, st.Port, st.Endpoint = w.ListenOf(), w.PortOf(), w.EndpointOf()
		if sub, ok := cfg.WireGuardSubnet(); ok {
			st.Address = sub.String()
		}
		if d.wg.keyDir != "" {
			if k, err := wireguard.LoadServerKey(d.wg.keyDir); err == nil {
				pub, _ := wireguard.PublicKey(k)
				st.PublicKey = pub.String()
			}
		}
	}
	d.wg.mu.Lock()
	out, states, polled, pollErr, live := d.wg.out, d.wg.peers, d.wg.polled, d.wg.err, d.wg.live
	d.wg.mu.Unlock()
	if st.Enabled && live != "" && st.PublicKey != "" && live != st.PublicKey {
		st.KeyPending, st.ActivePublicKey = true, live
	}
	if st.Enabled {
		switch {
		case pollErr != "":
			st.Tunnel, st.Error = "down", pollErr
		case polled.IsZero():
			st.Tunnel = "starting" // not read yet (every 10 s)
		default:
			st.Tunnel = "up"
		}
		if !polled.IsZero() {
			t := polled
			st.ReadAt = &t
		}
	}
	byKey := map[string]wireguard.PeerState{}
	for _, s := range states {
		byKey[s.PublicKey] = s
	}
	now := d.Now()
	for _, p := range cfg.WireGuardPeers {
		vp := VPNPeer{Name: p.Name, User: p.User, Address: p.Address, State: "idle"}
		if why := out[p.Name]; why != "" {
			vp.State, vp.Why = "left-out", why
		} else if s, ok := byKey[p.PublicKey]; ok {
			vp.Endpoint, vp.RxBytes, vp.TxBytes = s.Endpoint, s.RxBytes, s.TxBytes
			if !s.LastHandshake.IsZero() {
				t := s.LastHandshake
				vp.LastHandshake = &t
			}
			if st.Enabled && s.Connected(now) {
				vp.State = "connected"
				st.Connected++
			}
		}
		st.Peers = append(st.Peers, vp)
	}
	return st
}

// VPNPeerAdded is what adding (or rekeying) a peer returns: the client
// config, shown once. The private key is in nothing else.
type VPNPeerAdded struct {
	Peer   config.WireGuardPeer `json:"peer"`
	Config string               `json:"config"`
	// OwnKey: the user made the key pair; Config has a placeholder for the
	// private key.
	OwnKey bool   `json:"own_key"`
	Note   string `json:"note"`
}

// VPNPeerRequest adds a peer (Rekey false) or gives one a new key pair.
type VPNPeerRequest struct {
	Name      string `json:"name"`
	User      string `json:"user"`
	Address   string `json:"address,omitempty"`    // add: unset picks the next free one
	PublicKey string `json:"public_key,omitempty"` // the user made the key pair
	Rekey     bool   `json:"rekey,omitempty"`
}

// AddVPNPeerAs puts a peer in the candidate, with a new key pair unless the
// request brings a public key, and returns the client config. It takes
// effect at the next commit.
func (d *Daemon) AddVPNPeerAs(c accounts.Caller, req VPNPeerRequest) (*VPNPeerAdded, error) {
	if _, err := d.Authorize(c, accounts.NeedChange(accounts.VPN)); err != nil {
		return nil, err
	}
	if d.wg.keyDir == "" {
		return nil, fmt.Errorf("%w: WireGuard isn't available on this system", ErrInvalid)
	}
	cand, err := d.store.Candidate()
	if err != nil {
		return nil, err
	}
	cfg, err := config.Parse(cand)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	old, exists := cfg.WireGuardPeer(req.Name)
	switch {
	case req.Rekey && !exists:
		return nil, fmt.Errorf("%w: no peer %q in the candidate", accounts.ErrNotFound, req.Name)
	case !req.Rekey && exists:
		return nil, fmt.Errorf("%w: peer %q exists; rekey it, or delete it first", ErrInvalid, req.Name)
	case req.Rekey:
		req.User, req.Address = old.User, old.Address
	}
	if req.User == "" {
		return nil, fmt.Errorf("%w: a user is required: the SJB-OS user the device belongs to", ErrInvalid)
	}
	if d.accounts != nil {
		if _, err := d.accounts.User(req.User); errors.Is(err, accounts.ErrNotFound) {
			return nil, fmt.Errorf("%w: no user %q (show users lists them)", ErrInvalid, req.User)
		}
	}
	if req.Address == "" {
		a, err := cfg.NextWireGuardAddress()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		req.Address = a.String()
	}
	priv := ""
	if req.PublicKey == "" {
		k, err := wireguard.GenerateKey()
		if err != nil {
			return nil, err
		}
		pub, err := wireguard.PublicKey(k)
		if err != nil {
			return nil, err
		}
		priv, req.PublicKey = k.String(), pub.String()
	} else if _, err := wireguard.ParseKey(req.PublicKey); err != nil {
		return nil, fmt.Errorf("%w: public key: %v", ErrInvalid, err)
	}
	m, err := cliconf.LoadYAML(cand)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	for _, words := range [][]string{
		{"wireguard-peer", req.Name, "user", req.User},
		{"wireguard-peer", req.Name, "public-key", req.PublicKey},
		{"wireguard-peer", req.Name, "address", req.Address},
	} {
		if err := m.Set(words); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	}
	data, err := m.YAML()
	if err != nil {
		return nil, err
	}
	newCfg, err := parse(data)
	if err != nil {
		return nil, err
	}
	peer, _ := newCfg.WireGuardPeer(req.Name)
	key, _, err := wireguard.EnsureServerKey(d.wg.keyDir)
	if err != nil {
		return nil, fmt.Errorf("server key: %w", err)
	}
	serverPub, err := wireguard.PublicKey(key)
	if err != nil {
		return nil, err
	}
	client, err := wireguard.ClientFor(newCfg, peer, priv, serverPub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := d.SetCandidateAs(c, data); err != nil {
		return nil, err
	}
	what := "added"
	if req.Rekey {
		what = "rekeyed"
	}
	d.log.Info("VPN peer "+what+" in the candidate", "peer", req.Name, "user", req.User, "by", c.Author())
	note := "Commit to let the device connect. This config holds the device's private key and is not shown again: import it now."
	if priv == "" {
		note = "Commit to let the device connect. Put the device's own private key in the config where it says so."
	}
	if req.Rekey {
		note += " The old key stops working at the commit."
	}
	d.wg.mu.Lock()
	live := d.wg.live
	d.wg.mu.Unlock()
	if live != "" && live != serverPub.String() {
		note += " The tunnel isn't using the server's new key yet (show vpn), so this config won't connect until it is."
	}
	return &VPNPeerAdded{Peer: peer, Config: wireguard.ClientConfig(client), OwnKey: priv == "", Note: note}, nil
}

// RekeyVPNServerAs replaces the server's key. Every client config must be
// issued again; the tunnel takes the new key at once.
func (d *Daemon) RekeyVPNServerAs(c accounts.Caller) (*VPNServerRekey, error) {
	if _, err := d.Authorize(c, accounts.NeedChange(accounts.VPN)); err != nil {
		return nil, err
	}
	if d.wg.keyDir == "" {
		return nil, fmt.Errorf("%w: WireGuard isn't available on this system", ErrInvalid)
	}
	k, err := wireguard.GenerateKey()
	if err != nil {
		return nil, err
	}
	pub, err := wireguard.PublicKey(k)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := wireguard.SaveServerKey(d.wg.keyDir, k); err != nil {
		return nil, err
	}
	d.log.Warn("WireGuard server key replaced: every device needs a new config", "public_key", pub.String(), "by", c.Author())
	res := &VPNServerRekey{PublicKey: pub.String()}
	var problems []string
	for _, w := range d.syncNetLocked(nicaddr.Background) {
		d.log.Warn(w)
		if strings.Contains(w, config.WireGuardDevice) || strings.Contains(strings.ToLower(w), "wireguard") {
			problems = append(problems, w)
		}
	}
	if d.wantWG == nil || !d.wantWG.WireGuard.On() || d.wg.dump == nil {
		res.Warning = "WireGuard is off: the tunnel uses this key when it's turned on."
		return res, nil
	}
	// Saved isn't applied: read the key the running tunnel uses.
	var live string
	out, err := d.wg.dump(config.WireGuardDevice)
	if err == nil {
		live, _, err = wireguard.ParseDump(out)
	}
	if err != nil {
		problems = append(problems, err.Error())
	} else {
		d.wg.mu.Lock()
		d.wg.live = live
		d.wg.mu.Unlock()
	}
	if live == pub.String() {
		res.Applied = true
		return res, nil
	}
	why := "the tunnel still uses the old key"
	if len(problems) > 0 {
		why = strings.Join(problems, "; ")
	}
	res.Warning = "The new key is saved but not applied yet (" + why + "). ngfwd retries every 10 s; show vpn says when it's live. Device configs issued until then won't connect."
	d.log.Warn("WireGuard server key saved but not applied yet", "why", why)
	return res, nil
}

// VPNServerRekey reports a server rekey. Applied: the running tunnel uses
// the new key; otherwise Warning says why not (the key is saved either way,
// and the 10 s resync keeps applying it).
type VPNServerRekey struct {
	PublicKey string `json:"public_key"`
	Applied   bool   `json:"applied"`
	Warning   string `json:"warning,omitempty"`
}

// VPNPeerNames lists the candidate's peers (completion).
func (d *Daemon) VPNPeerNames() []string {
	cand, err := d.store.Candidate()
	if err != nil {
		return nil
	}
	cfg, err := config.Parse(cand)
	if err != nil {
		return nil
	}
	var out []string
	for _, p := range cfg.WireGuardPeers {
		out = append(out, p.Name)
	}
	slices.Sort(out)
	return out
}
