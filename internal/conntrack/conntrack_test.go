package conntrack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The label's name is added to conntrack-tools' file once, beside any other
// labels there.
func TestEnsureLabel(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "xtables", "connlabel.conf")
	e := Exec{Conf: conf}
	if err := e.ensureLabel(); err != nil {
		t.Fatal(err)
	}
	if err := e.ensureLabel(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(conf)
	if strings.Count(string(data), "1 sjb-checked") != 1 {
		t.Fatalf("file:\n%s", data)
	}
	os.WriteFile(conf, []byte("0 other"), 0o644)
	if err := e.ensureLabel(); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(conf)
	if !strings.HasPrefix(string(data), "0 other\n") || !strings.Contains(string(data), "\n1 sjb-checked\n") {
		t.Fatalf("other labels kept? file:\n%s", data)
	}
}
