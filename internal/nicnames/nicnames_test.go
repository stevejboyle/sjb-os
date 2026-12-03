package nicnames

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fakeSys builds /sys/class/net under root: phys NICs get a device link to
// a PCI directory and type 1; virtual ones have no device.
func fakeSys(t *testing.T, root string, phys map[string][2]string, virtual ...string) {
	t.Helper()
	for name, v := range phys { // v = {pci, mac}
		base := filepath.Join(root, "class", "net", name)
		pci := filepath.Join(root, "devices", "pci0000:00", v[0])
		for _, d := range []string{base, pci} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(pci, filepath.Join(base, "device")); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(base, "type"), []byte("1\n"), 0o644)
		os.WriteFile(filepath.Join(base, "address"), []byte(v[1]+"\n"), 0o644)
	}
	for _, name := range virtual {
		base := filepath.Join(root, "class", "net", name)
		os.MkdirAll(base, 0o755)
		os.WriteFile(filepath.Join(base, "type"), []byte("1\n"), 0o644)
		os.WriteFile(filepath.Join(base, "address"), []byte("02:00:00:00:00:99\n"), 0o644)
	}
}

func TestIsExtra(t *testing.T) {
	for name, want := range map[string]bool{"nic3": true, "nic12": true, "nic2": false, "nic03": false, "nic": false, "nic3x": false, "inside": false} {
		if IsExtra(name) != want {
			t.Errorf("IsExtra(%q) = %v", name, !want)
		}
	}
}

func TestPlanNamesUnnamedInPCIOrder(t *testing.T) {
	root := t.TempDir()
	fakeSys(t, root, map[string][2]string{
		"mgmt":    {"0000:03:00.0", "00:50:56:00:00:01"},
		"inside":  {"0000:0b:00.0", "00:50:56:00:00:02"},
		"outside": {"0000:13:00.0", "00:50:56:00:00:03"},
		"ens256":  {"0000:1c:00.0", "00:50:56:00:00:05"},
		"ens224":  {"0000:1b:00.0", "00:50:56:00:00:04"},
		"nic3":    {"0000:1a:00.0", "00:50:56:00:00:06"},
	}, "veth0", "lo")
	nics, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(nics) != 6 {
		t.Fatalf("scan found %d NICs, want the 6 physical ones: %+v", len(nics), nics)
	}
	got := Plan(nics)
	want := []Rename{
		{From: "ens224", To: "nic4", MAC: "00:50:56:00:00:04"},
		{From: "ens256", To: "nic5", MAC: "00:50:56:00:00:05"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan = %+v, want %+v", got, want)
	}
}

func TestPlanNothingToDo(t *testing.T) {
	if p := Plan([]NIC{{Name: "mgmt", MAC: "a"}, {Name: "inside", MAC: "b"}, {Name: "nic3", MAC: "c"}}); len(p) != 0 {
		t.Fatalf("plan = %+v, want nothing", p)
	}
}

func TestApplyWritesLinkThenRenames(t *testing.T) {
	root, links := t.TempDir(), t.TempDir()
	fakeSys(t, root, map[string][2]string{
		"mgmt": {"0000:03:00.0", "00:50:56:00:00:01"},
		"eth3": {"0000:1b:00.0", "00:50:56:00:00:04"},
	})
	var calls []string
	n := Namer{SysRoot: root, LinkDir: links, Run: func(a ...string) error {
		calls = append(calls, strings.Join(a, " "))
		return nil
	}}
	done, err := n.Apply()
	if err != nil || len(done) != 1 || done[0].To != "nic3" {
		t.Fatalf("apply = %+v, %v", done, err)
	}
	if want := []string{"link set eth3 down", "link set eth3 name nic3"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("ip calls %q, want %q", calls, want)
	}
	b, err := os.ReadFile(filepath.Join(links, "10-nic3.link"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "[Match]\nMACAddress=00:50:56:00:00:04\nType=ether\n\n[Link]\nName=nic3\n"; string(b) != want {
		t.Fatalf(".link file:\n%s\nwant:\n%s", b, want)
	}
}
