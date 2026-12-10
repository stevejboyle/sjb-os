package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stevejboyle/sjb-os/internal/accounts"
	"github.com/stevejboyle/sjb-os/internal/netdev"
	"github.com/stevejboyle/sjb-os/internal/wireguard"
)

// recNetdev records the last Want.
type recNetdev struct {
	mu   sync.Mutex
	want netdev.Want
}

func (r *recNetdev) Sync(w netdev.Want) ([]netdev.State, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.want = w
	return nil, nil
}

func (r *recNetdev) wg() *netdev.WireGuard {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.want.WireGuard
}

const (
	aliceKey = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=" // gitleaks:allow (a test public key, not a secret)
	bobKey   = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=" // gitleaks:allow (a test public key, not a secret)
)

func vpnConfig(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../examples/vpn.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type wgFixture struct {
	d      *Daemon
	net    *recNetdev
	acct   *accounts.Store
	keyDir string
	mu     sync.Mutex
	dump   string
}

func (f *wgFixture) setDump(lines ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dump = "cHJpdg=\tc2VydmVy=\t51820\toff\n" + strings.Join(lines, "")
}

func peerLine(key string, handshake time.Time) string {
	hs := int64(0)
	if !handshake.IsZero() {
		hs = handshake.Unix()
	}
	return fmt.Sprintf("%s\t(none)\t198.51.100.20:61234\t10.99.0.10/32\t%d\t100\t200\t25\n", key, hs)
}

func setupWG(t *testing.T) *wgFixture {
	t.Helper()
	d, _ := setup(t)
	f := &wgFixture{d: d, net: &recNetdev{}, keyDir: filepath.Join(t.TempDir(), "wireguard")}
	f.acct = withAccounts(t, d)
	for _, u := range []string{"alice", "bob"} {
		if err := f.acct.AddUser(accounts.Root, u, accounts.RoleReadOnly, "a-long-password"); err != nil {
			t.Fatal(err)
		}
	}
	d.SetNetdev(f.net)
	f.setDump()
	d.SetWireGuard(f.keyDir, func(dev string) (string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.dump, nil
	})
	if err := d.SetCandidate([]byte(vpnConfig(t))); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Commit("steve", "vpn", 0); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestWireGuardDevice(t *testing.T) {
	f := setupWG(t)
	wg := f.net.wg()
	if wg == nil || wg.Name != "wg0" || wg.Addr != "10.99.0.1/24" {
		t.Fatalf("want %+v", wg)
	}
	for _, s := range []string{"ListenPort = 51820", aliceKey, bobKey, "AllowedIPs = 10.99.0.10/32"} {
		if !strings.Contains(wg.Conf, s) {
			t.Fatalf("server config lacks %q:\n%s", s, wg.Conf)
		}
	}
	key, err := wireguard.LoadServerKey(f.keyDir)
	if err != nil || !strings.Contains(wg.Conf, "PrivateKey = "+key.String()) {
		t.Fatalf("server key %v", err)
	}

	// Disabling bob leaves his device out at the next resync, no commit.
	yes := true
	if err := f.acct.UpdateUser(accounts.Root, "bob", nil, &yes); err != nil {
		t.Fatal(err)
	}
	f.d.ReconcileRoutes()
	if strings.Contains(f.net.wg().Conf, bobKey) {
		t.Fatal("a disabled user's device is still in the tunnel")
	}
	f.d.PollWireGuard()
	st := f.d.VPN()
	if !st.Enabled || st.Tunnel != "up" || len(st.Peers) != 2 || st.Peers[1].State != "left-out" || !strings.Contains(st.Peers[1].Why, "disabled") {
		t.Fatalf("status %+v", st)
	}
	pub, _ := wireguard.PublicKey(key)
	if st.PublicKey != pub.String() {
		t.Fatalf("status public key %q", st.PublicKey)
	}
	no := false
	f.acct.UpdateUser(accounts.Root, "bob", nil, &no)
	f.d.ReconcileRoutes()
	if !strings.Contains(f.net.wg().Conf, bobKey) {
		t.Fatal("bob not back after re-enabling")
	}

	// Off: no device.
	cfg := strings.Replace(vpnConfig(t), "enabled: \"on\"", "enabled: \"off\"", 1)
	cfg = strings.Replace(cfg, "  - name: wg0\n    zone: vpn\n    address: 10.99.0.1/24\n", "", 1)
	if err := f.d.SetCandidate([]byte(cfg)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.Commit("steve", "vpn off", 0); err != nil {
		t.Fatal(err)
	}
	if f.net.wg() != nil {
		t.Fatal("tunnel still wanted when off")
	}
}

func TestWireGuardTags(t *testing.T) {
	f := setupWG(t)
	now := time.Now()
	f.setDump(peerLine(aliceKey, now.Add(-30*time.Second)), peerLine(bobKey, time.Time{}))
	f.d.PollWireGuard()
	if got := f.d.ListTags("vpn-user.alice"); len(got) != 1 || got[0].IP.String() != "10.99.0.10" {
		t.Fatalf("alice's tag: %+v", got)
	}
	if got := f.d.ListTags("vpn"); len(got) != 1 {
		t.Fatalf("vpn tag: %+v", got)
	}
	if got := f.d.ListTags("vpn-user.bob"); len(got) != 0 {
		t.Fatalf("bob never connected but is tagged: %+v", got)
	}
	st := f.d.VPN()
	if st.Connected != 1 || st.Peers[0].State != "connected" || st.Peers[0].Endpoint != "198.51.100.20:61234" || st.Peers[0].RxBytes != 100 {
		t.Fatalf("status %+v", st)
	}
	// Handshake too old: disconnected, tags gone.
	f.setDump(peerLine(aliceKey, now.Add(-5*time.Minute)))
	f.d.PollWireGuard()
	if got := f.d.ListTags("vpn-user.alice"); len(got) != 0 {
		t.Fatalf("tag kept after disconnect: %+v", got)
	}
	// Connected again, then alice is disabled: tags go with the device.
	f.setDump(peerLine(aliceKey, now))
	f.d.PollWireGuard()
	yes := true
	f.acct.UpdateUser(accounts.Root, "alice", nil, &yes)
	f.d.ReconcileRoutes()
	f.d.PollWireGuard()
	if got := f.d.ListTags("vpn"); len(got) != 0 {
		t.Fatalf("a disabled user's device keeps its tags: %+v", got)
	}
}

func TestWireGuardCommitChecks(t *testing.T) {
	f := setupWG(t)
	cfg := strings.Replace(vpnConfig(t), "user: bob", "user: carol", 1)
	f.d.SetCandidate([]byte(cfg))
	if _, err := f.d.Commit("steve", "carol", 0); err == nil || !strings.Contains(err.Error(), `no user "carol"`) {
		t.Fatalf("unknown user: %v", err)
	}
	d, _ := setup(t) // no SetWireGuard: not available
	d.SetCandidate([]byte(vpnConfig(t)))
	if _, err := d.Commit("steve", "vpn", 0); err == nil || !strings.Contains(err.Error(), "isn't available") {
		t.Fatalf("unavailable: %v", err)
	}
}

func TestAddVPNPeer(t *testing.T) {
	f := setupWG(t)
	root := accounts.Root
	res, err := f.d.AddVPNPeerAs(root, VPNPeerRequest{Name: "alice-phone", User: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if res.OwnKey || res.Peer.Address != "10.99.0.2" || !strings.Contains(res.Config, "Endpoint = vpn.example.com:51820") {
		t.Fatalf("%+v", res)
	}
	var priv string
	for _, l := range strings.Split(res.Config, "\n") {
		if p, ok := strings.CutPrefix(l, "PrivateKey = "); ok {
			priv = p
		}
	}
	k, err := wireguard.ParseKey(priv)
	if err != nil {
		t.Fatalf("private key %q: %v", priv, err)
	}
	pub, _ := wireguard.PublicKey(k)
	cand, _ := f.d.Candidate()
	if !strings.Contains(string(cand), pub.String()) || strings.Contains(string(cand), priv) {
		t.Fatal("the candidate must hold the public key and never the private one")
	}
	if _, err := f.d.Commit("steve", "phone", 0); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.net.wg().Conf, pub.String()) {
		t.Fatal("new peer not in the tunnel after commit")
	}

	// Rekey: same address and user, new key.
	re, err := f.d.AddVPNPeerAs(root, VPNPeerRequest{Name: "alice-phone", Rekey: true})
	if err != nil || re.Peer.Address != "10.99.0.2" || re.Peer.User != "alice" || re.Peer.PublicKey == pub.String() {
		t.Fatalf("rekey %+v %v", re, err)
	}
	// The user's own key: no private key in the config.
	own, err := f.d.AddVPNPeerAs(root, VPNPeerRequest{Name: "bob-tablet", User: "bob", PublicKey: "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="})
	if err != nil || !own.OwnKey || !strings.Contains(own.Config, wireguard.PrivateKeyPlaceholder) {
		t.Fatalf("own key %+v %v", own, err)
	}
	for name, req := range map[string]VPNPeerRequest{
		"exists":       {Name: "alice-laptop", User: "alice"},
		"no user":      {Name: "x", User: "carol"},
		"bad key":      {Name: "y", User: "bob", PublicKey: "nope"},
		"rekey absent": {Name: "ghost", Rekey: true},
	} {
		if _, err := f.d.AddVPNPeerAs(root, req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A read-only user can't.
	if _, err := f.d.AddVPNPeerAs(accounts.Caller{Name: "reader", Via: "cli"}, VPNPeerRequest{Name: "z", User: "bob"}); err == nil {
		t.Error("read-only user added a peer")
	}
}

func TestRekeyVPNServer(t *testing.T) {
	f := setupWG(t)
	before := f.net.wg().Conf
	pub, err := f.d.RekeyVPNServerAs(accounts.Root)
	if err != nil {
		t.Fatal(err)
	}
	if f.net.wg().Conf == before || f.d.VPN().PublicKey != pub {
		t.Fatal("new key not applied")
	}
}

// An encrypted backup carries the VPN server key; restoring it puts the
// same key back, and a plain backup has none.
func TestWireGuardKeyInBackup(t *testing.T) {
	f := setupWG(t)
	want, err := wireguard.LoadServerKey(f.keyDir)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := f.d.ExportBackup(accounts.Root, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.Data, want.String()) {
		t.Fatal("plain backup holds the server key")
	}
	b, err := f.d.ExportBackup(accounts.Root, true, "a long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.RekeyVPNServerAs(accounts.Root); err != nil {
		t.Fatal(err)
	}
	res, err := f.d.RestoreBackup(accounts.Root, RestoreRequest{Data: b.Data, Passphrase: "a long passphrase", Accounts: true})
	if err != nil || !res.WireGuardKey {
		t.Fatalf("%+v %v", res, err)
	}
	if got, _ := wireguard.LoadServerKey(f.keyDir); got != want {
		t.Fatal("server key not restored")
	}
}
