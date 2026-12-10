package netdev

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const wgKernel = `[
 {"ifname":"outside","flags":["UP"]},
 {"ifname":"wg0","flags":["UP"],"linkinfo":{"info_kind":"wireguard"},
  "addr_info":[{"family":"inet","local":"10.99.0.1","prefixlen":24,"scope":"global"}]}
]`

func TestSyncWireGuard(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "run", "wg0.conf")
	var wgCalls []string
	e := func(show string) (*fakeIP, Exec) {
		f := &fakeIP{show: show}
		return f, Exec{Run: f.run, WGConf: conf, RunWG: func(args ...string) ([]byte, error) {
			wgCalls = append(wgCalls, strings.Join(args, " "))
			return nil, nil
		}}
	}
	want := &WireGuard{Name: "wg0", Addr: "10.99.0.1/24", Conf: "[Interface]\nPrivateKey = x\n"}

	// New: created, config written (0600), synced, addressed, up.
	f, x := e(`[{"ifname":"outside","flags":["UP"]}]`)
	states, err := x.Sync(Want{WireGuard: want})
	if err != nil || len(states) != 1 || !states[0].OK || states[0].Kind != "wireguard" {
		t.Fatalf("%+v %v", states, err)
	}
	if got := strings.Join(f.calls, "\n"); got != "link add wg0 type wireguard\naddr add 10.99.0.1/24 dev wg0\nlink set wg0 up" {
		t.Fatalf("ip calls:\n%s", got)
	}
	if got := strings.Join(wgCalls, "\n"); got != "syncconf wg0 "+conf {
		t.Fatalf("wg calls %q", got)
	}
	b, err := os.ReadFile(conf)
	fi, _ := os.Stat(conf)
	if err != nil || string(b) != want.Conf || fi.Mode().Perm() != 0o600 {
		t.Fatalf("conf %q %v %v", b, fi.Mode(), err)
	}

	// Steady: no ip changes, syncconf again (it fixes hand-made changes).
	wgCalls = nil
	f, x = e(wgKernel)
	if _, err := x.Sync(Want{WireGuard: want}); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 || len(wgCalls) != 1 {
		t.Fatalf("steady: ip %q wg %q", f.calls, wgCalls)
	}

	// Off: wg0 deleted, the config (with the key) removed.
	wgCalls = nil
	f, x = e(wgKernel)
	if _, err := x.Sync(Want{}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.calls, "\n"); got != "link del wg0" || len(wgCalls) != 0 {
		t.Fatalf("off: ip %q wg %q", got, wgCalls)
	}
	if _, err := os.Stat(conf); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config left behind: %v", err)
	}
}

func TestWGDumpToolsMissing(t *testing.T) {
	// An absolute path that isn't there, as on an appliance mid-upgrade.
	_, err := Exec{WG: filepath.Join(t.TempDir(), "wg")}.WGDump("wg0")
	if err == nil || !strings.Contains(err.Error(), "wireguard-tools isn't installed yet") {
		t.Fatalf("%v", err)
	}
}

func TestSyncWireGuardToolsMissing(t *testing.T) {
	f := &fakeIP{show: wgKernel}
	x := Exec{Run: f.run, WGConf: filepath.Join(t.TempDir(), "wg0.conf"), RunWG: func(args ...string) ([]byte, error) {
		return nil, &exec.Error{Name: "wg", Err: exec.ErrNotFound}
	}}
	states, err := x.Sync(Want{WireGuard: &WireGuard{Name: "wg0", Addr: "10.99.0.1/24", Conf: "c"}})
	if err != nil || len(states) != 1 || states[0].OK || !strings.Contains(states[0].Error, "wireguard-tools isn't installed yet") {
		t.Fatalf("%+v %v", states, err)
	}
}
