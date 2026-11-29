package ips

import (
	"os"
	"strings"
	"testing"
)

// The shipped suricata.yaml: Suricata only marks packets and the firewall
// decides (nfq mode accept). Its inline stream engine must not drop on its
// own: with stream.drop-invalid on (the inline default) it dropped SYNs that
// reused a recent flow's ports, so tlsd's leg round the loop timed out and
// allowed connections were reset (0.9.18-r02, found under load).
func TestSuricataConfigNeverDropsOnItsOwn(t *testing.T) {
	b, err := os.ReadFile("../../deploy/appliance/rootfs/usr/share/sjb-os/ips/suricata.yaml")
	if err != nil {
		t.Fatal(err)
	}
	section := func(name string) string {
		s := string(b)
		i := strings.Index(s, "\n"+name+":\n")
		if i < 0 {
			t.Fatalf("no %s section", name)
		}
		s = s[i+len(name)+3:]
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if l != "" && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "#") {
				break
			}
			out = append(out, strings.TrimSpace(l))
		}
		return strings.Join(out, "\n")
	}
	if st := section("stream"); !strings.Contains(st, "\ndrop-invalid: no\n") {
		t.Errorf("stream section has no drop-invalid: no:\n%s", st)
	}
	if nq := section("nfq"); !strings.Contains(nq, "mode: accept") || !strings.Contains(nq, "fail-open: yes") {
		t.Errorf("nfq section:\n%s", nq)
	}
}
