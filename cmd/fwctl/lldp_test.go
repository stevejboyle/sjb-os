package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stevejboyle/sjb-os/internal/lldp"
	"github.com/stevejboyle/sjb-os/internal/netdev"
)

func TestWriteLLDP(t *testing.T) {
	var b bytes.Buffer
	writeLLDP(&b, lldpStatus{State: "off"})
	if !strings.Contains(b.String(), "LLDP:        off") || !strings.Contains(b.String(), "set lldp enabled on") {
		t.Fatalf("off:\n%s", b.String())
	}
	b.Reset()
	st := lldpStatus{State: "running", Mode: "rx-and-tx", Interfaces: []string{"inside", "nic3", "nic4"}, Interval: 30,
		Neighbors: []lldp.Neighbor{{Interface: "nic3", SystemName: "sw1", ChassisID: "00:11:22:33:44:55", PortID: "Gi1/0/7", PortDescr: "uplink fw", MgmtAddrs: []string{"10.0.0.2"}, Age: "0 day, 00:01:10"}}}
	writeLLDP(&b, st)
	for _, want := range []string{"on, running", "rx-and-tx", "inside nic3 nic4", "every 30 s (hold time 120 s)", "neighbours:  1"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("lacks %q:\n%s", want, b.String())
		}
	}
	b.Reset()
	if err := writeLLDPNeighbors(&b, st); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"INTERFACE", "nic3", "sw1", "Gi1/0/7 (uplink fw)", "10.0.0.2", "1m10s"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("neighbours lack %q:\n%s", want, b.String())
		}
	}
	b.Reset()
	st.Neighbors = nil
	writeLLDPNeighbors(&b, st)
	if !strings.Contains(b.String(), "No LLDP neighbours") {
		t.Fatalf("none:\n%s", b.String())
	}
}

func TestWriteBonds(t *testing.T) {
	var b bytes.Buffer
	writeBonds(&b, nil)
	if b.Len() != 0 {
		t.Fatalf("no bonds printed %q", b.String())
	}
	writeBonds(&b, []netdev.BondStatus{{Name: "lag1", Mode: "active-backup", Active: "nic4", Members: []netdev.BondMember{
		{Name: "nic3", Link: "down", Failures: 1},
		{Name: "nic4", Link: "up", Active: true},
		{Name: "nic5", Link: "not in the bond"},
	}}})
	out := b.String()
	for _, want := range []string{"lag1", "active-backup, active nic4", "member of lag1, backup, down", "member of lag1, active, up", "member of lag1, not in the bond"} {
		if !strings.Contains(out, want) {
			t.Fatalf("lacks %q:\n%s", want, out)
		}
	}
}
