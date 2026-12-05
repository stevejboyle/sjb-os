package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/stevejboyle/sjb-os/internal/lldp"
	"github.com/stevejboyle/sjb-os/internal/netdev"
)

// lldpStatus is GET /v1/lldp.
type lldpStatus struct {
	State      string          `json:"state"`
	Mode       string          `json:"mode"`
	Interfaces []string        `json:"interfaces"`
	Interval   int             `json:"tx_interval_seconds"`
	Error      string          `json:"error"`
	Neighbors  []lldp.Neighbor `json:"neighbors"`
	ReadAt     *time.Time      `json:"neighbors_read_at"`
	ReadError  string          `json:"neighbors_error"`
}

func getLLDP() (lldpStatus, error) {
	var st lldpStatus
	out, err := call("GET", "/v1/lldp", nil)
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(out, &st)
}

// showLLDP prints LLDP's state (neighbors: the neighbours table).
func showLLDP(neighbors bool) error {
	st, err := getLLDP()
	if err != nil {
		return err
	}
	if neighbors {
		return writeLLDPNeighbors(os.Stdout, st)
	}
	return writeLLDP(os.Stdout, st)
}

func writeLLDP(w io.Writer, st lldpStatus) error {
	state := map[string]string{
		"off":             "off",
		"running":         "on, running",
		"waiting-install": "on, but lldpd isn't installed yet (an upgrade installs it in the background)",
		"failed":          "on, NOT RUNNING",
	}[st.State]
	if state == "" {
		state = st.State
	}
	fmt.Fprintf(w, "LLDP:        %s\n", state)
	if st.Error != "" {
		fmt.Fprintf(w, "problem:     %s\n", st.Error)
	}
	if st.State == "off" {
		fmt.Fprintln(w, "\nTurn it on in configure mode: set lldp enabled on, then commit.")
		return nil
	}
	fmt.Fprintf(w, "mode:        %s\n", st.Mode)
	fmt.Fprintf(w, "interfaces:  %s\n", strings.Join(st.Interfaces, " "))
	if st.Interval > 0 {
		fmt.Fprintf(w, "transmit:    every %d s (hold time %d s)\n", st.Interval, st.Interval*4)
	}
	if st.State == "running" {
		fmt.Fprintf(w, "neighbours:  %d (show lldp neighbors)\n", len(st.Neighbors))
	}
	return nil
}

func writeLLDPNeighbors(w io.Writer, st lldpStatus) error {
	switch {
	case st.State != "running":
		fmt.Fprintln(w, "LLDP isn't running (show lldp).")
		return nil
	case st.ReadError != "":
		return fmt.Errorf("reading the neighbours: %s", st.ReadError)
	case len(st.Neighbors) == 0:
		fmt.Fprintf(w, "No LLDP neighbours heard on %s yet. Switches send every 30 s or so;\n", strings.Join(st.Interfaces, " "))
		fmt.Fprintln(w, "on ESXi the port group (or distributed switch) must pass LLDP to the VM.")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	defer tw.Flush()
	fmt.Fprintln(tw, "INTERFACE\tNEIGHBOUR\tPORT\tMANAGEMENT\tCHASSIS ID\tAGE")
	for _, n := range st.Neighbors {
		port := n.PortID
		if n.PortDescr != "" && n.PortDescr != n.PortID {
			port += " (" + n.PortDescr + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", n.Interface, or(n.SystemName, "-"), port, or(strings.Join(n.MgmtAddrs, " "), "-"), n.ChassisID, or(lldp.ShortAge(n.Age), "-"))
	}
	return nil
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// writeBonds prints each bond with its members under it (show interfaces).
func writeBonds(w io.Writer, bonds []netdev.BondStatus) {
	if len(bonds) == 0 {
		return
	}
	fmt.Fprintln(w, "\nbonds:")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	defer tw.Flush()
	fmt.Fprintln(tw, "  BOND / MEMBER\tSTATE\tLINK FAILURES")
	for _, b := range bonds {
		st := b.Mode
		switch {
		case b.Error != "":
			st = "PROBLEM: " + b.Error
		case b.Active == "":
			st += ", NO MEMBER UP"
		default:
			st += ", active " + b.Active
		}
		fmt.Fprintf(tw, "  %s\t%s\t\n", b.Name, st)
		for _, m := range b.Members {
			ms := "member of " + b.Name + ", "
			if m.Active {
				ms += "active, "
			} else if m.Link != "" && m.Link != "not in the bond" {
				ms += "backup, "
			}
			ms += m.Link
			fmt.Fprintf(tw, "    %s\t%s\t%d\n", m.Name, ms, m.Failures)
		}
	}
}

func showBonds() error {
	out, err := call("GET", "/v1/bonds", nil)
	if err != nil {
		return err
	}
	var bonds []netdev.BondStatus
	if err := json.Unmarshal(out, &bonds); err != nil {
		return err
	}
	writeBonds(os.Stdout, bonds)
	return nil
}
