package wireguard

import (
	"context"
	"encoding/hex"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stevejboyle/sjb-os/internal/config"
)

// RFC 7748 section 6.1: Alice's X25519 key pair (what `wg pubkey` computes).
func TestPublicKey(t *testing.T) {
	var priv Key
	b, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	copy(priv[:], b)
	pub, err := PublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(pub[:]); got != "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" {
		t.Fatalf("public key %s", got)
	}
	back, err := ParseKey(pub.String())
	if err != nil || back != pub {
		t.Fatalf("round trip %v %v", back, err)
	}
	if !config.ValidWireGuardKey(pub.String()) {
		t.Fatal("config rejects a real key")
	}
}

func TestGenerateKeyClamped(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if k[0]&7 != 0 || k[31]&128 != 0 || k[31]&64 == 0 {
		t.Fatalf("not clamped: %x", k)
	}
	k2, _ := GenerateKey()
	if k == k2 {
		t.Fatal("two keys alike")
	}
}

func TestEnsureServerKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wireguard")
	k, made, err := EnsureServerKey(dir)
	if err != nil || !made {
		t.Fatalf("first: %v %v", made, err)
	}
	fi, _ := os.Stat(filepath.Join(dir, ServerKeyFile))
	di, _ := os.Stat(dir)
	if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
		t.Fatalf("modes %v %v", fi.Mode(), di.Mode())
	}
	k2, made, err := EnsureServerKey(dir)
	if err != nil || made || k2 != k {
		t.Fatalf("second: %v %v", made, err)
	}
	os.WriteFile(filepath.Join(dir, ServerKeyFile), []byte("junk"), 0o600)
	if _, _, err := EnsureServerKey(dir); err == nil {
		t.Fatal("a damaged key was replaced, not reported")
	}
}

func cfg() *config.Config {
	c := &config.Config{
		Interfaces: []config.Interface{{Name: "wg0", Zone: "vpn", Address: "10.99.0.1/24"}},
		Addresses:  []config.Address{{Name: "inside-net", CIDR: "10.10.1.0/24"}},
		WireGuard: config.WireGuard{
			Enabled: "on", Endpoint: "vpn.example.com",
			Networks: []string{"inside-net"}, DNS: []string{"10.10.1.53"},
		},
	}
	return c
}

func TestClientConfig(t *testing.T) {
	var server Key
	server[0] = 1
	peer := config.WireGuardPeer{Name: "alice-laptop", User: "alice", Address: "10.99.0.10"}
	cl, err := ClientFor(cfg(), peer, "PRIV", server)
	if err != nil {
		t.Fatal(err)
	}
	want := `[Interface]
PrivateKey = PRIV
Address = 10.99.0.10/32
DNS = 10.10.1.53

[Peer]
PublicKey = ` + server.String() + `
AllowedIPs = 10.10.1.0/24, 10.99.0.1/32
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
`
	if got := ClientConfig(cl); got != want {
		t.Fatalf("split:\n%s\nwant:\n%s", got, want)
	}
	c := cfg()
	c.WireGuard.FullTunnel = true
	c.WireGuard.DNS = nil
	c.WireGuard.Endpoint = "198.51.100.7:4500"
	cl, _ = ClientFor(c, peer, "", server)
	got := ClientConfig(cl)
	for _, s := range []string{"PrivateKey = " + PrivateKeyPlaceholder, "AllowedIPs = 0.0.0.0/0\n", "Endpoint = 198.51.100.7:4500\n"} {
		if !strings.Contains(got, s) {
			t.Errorf("full tunnel config lacks %q:\n%s", s, got)
		}
	}
	if strings.Contains(got, "DNS") {
		t.Errorf("DNS line without servers:\n%s", got)
	}
	c.WireGuard.Endpoint = ""
	if _, err := ClientFor(c, peer, "", server); err == nil {
		t.Error("no endpoint accepted")
	}
}

func TestServerConfig(t *testing.T) {
	var priv Key
	got := ServerConfig(priv, 51820, []Peer{{PublicKey: "PUB1", Address: netip.MustParseAddr("10.99.0.10")}})
	want := "[Interface]\nPrivateKey = " + priv.String() + "\nListenPort = 51820\n\n[Peer]\nPublicKey = PUB1\nAllowedIPs = 10.99.0.10/32\n"
	if got != want {
		t.Fatalf("got\n%s", got)
	}
}

// Output of `wg show wg0 dump` (keys shortened).
const dump = "cHJpdg=\tc2VydmVy=\t51820\toff\n" +
	"YWxpY2U=\t(none)\t198.51.100.20:61234\t10.99.0.10/32\t1765300000\t123456\t654321\t25\n" +
	"Ym9i=\t(none)\t(none)\t10.99.0.11/32\t0\t0\t0\toff\n"

func TestParseDump(t *testing.T) {
	pub, peers, err := ParseDump(dump)
	if err != nil {
		t.Fatal(err)
	}
	if pub != "c2VydmVy=" || len(peers) != 2 {
		t.Fatalf("%q %d", pub, len(peers))
	}
	a, b := peers[0], peers[1]
	if a.Endpoint != "198.51.100.20:61234" || a.RxBytes != 123456 || a.TxBytes != 654321 || a.LastHandshake.Unix() != 1765300000 || a.AllowedIPs[0] != "10.99.0.10/32" {
		t.Fatalf("alice %+v", a)
	}
	if b.Endpoint != "" || !b.LastHandshake.IsZero() {
		t.Fatalf("bob %+v", b)
	}
	now := time.Unix(1765300000, 0)
	if !a.Connected(now.Add(2*time.Minute)) || a.Connected(now.Add(4*time.Minute)) || b.Connected(now) {
		t.Fatal("connected")
	}
	for _, bad := range []string{"", "a\tb\n", "a\tb\tc\td\nx\ty\n", "a\tb\tc\td\nk\t(none)\t(none)\t(none)\tnope\t0\t0\toff\n"} {
		if _, _, err := ParseDump(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestQR runs the real qrencode when it's installed (the appliance has it;
// CI and Macs may not).
func TestQR(t *testing.T) {
	path, err := exec.LookPath("qrencode")
	if err != nil {
		t.Skip("qrencode not installed")
	}
	old := QREncode
	QREncode = path
	defer func() { QREncode = old }()
	svg, err := QR(context.Background(), "[Interface]\nPrivateKey = x\n", QRSVG)
	if err != nil || !strings.Contains(svg, "<svg") {
		t.Fatalf("svg %.80q %v", svg, err)
	}
	term, err := QR(context.Background(), "x", QRTerminal)
	if err != nil || !strings.Contains(term, "█") {
		t.Fatalf("terminal %.80q %v", term, err)
	}
	if _, err := QR(context.Background(), "x", "png"); err == nil {
		t.Fatal("png accepted")
	}
}
