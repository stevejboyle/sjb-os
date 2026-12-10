package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	"github.com/stevejboyle/sjb-os/internal/wireguard"
)

// vpnStatus is GET /v1/vpn.
type vpnStatus struct {
	Enabled   bool   `json:"enabled"`
	Listen    string `json:"listen_interface"`
	Port      int    `json:"port"`
	Endpoint  string `json:"endpoint"`
	Address   string `json:"address"`
	PublicKey string `json:"public_key"`
	// KeyPending: the tunnel still runs on ActivePublicKey.
	KeyPending      bool       `json:"key_pending"`
	ActivePublicKey string     `json:"active_public_key"`
	Tunnel          string     `json:"tunnel"`
	Error           string     `json:"error"`
	Peers           []vpnPeer  `json:"peers"`
	ReadAt          *time.Time `json:"read_at"`
	Connected       int        `json:"connected"`
}

type vpnPeer struct {
	Name          string     `json:"name"`
	User          string     `json:"user"`
	Address       string     `json:"address"`
	State         string     `json:"state"`
	Why           string     `json:"why"`
	Endpoint      string     `json:"endpoint"`
	LastHandshake *time.Time `json:"last_handshake"`
	RxBytes       int64      `json:"rx_bytes"`
	TxBytes       int64      `json:"tx_bytes"`
}

// showVPN prints the tunnel (peers: the devices table).
func showVPN(peers bool) error {
	out, err := call("GET", "/v1/vpn", nil)
	if err != nil {
		return err
	}
	var st vpnStatus
	if err := json.Unmarshal(out, &st); err != nil {
		return err
	}
	if peers {
		return writeVPNPeers(os.Stdout, st)
	}
	return writeVPN(os.Stdout, st)
}

func writeVPN(w io.Writer, st vpnStatus) error {
	if !st.Enabled {
		fmt.Fprintln(w, "Remote access VPN (WireGuard): off")
		fmt.Fprintln(w, "\nTurn it on in configure mode: set zone vpn, set interface wg0 zone vpn address 10.99.0.1/24,")
		fmt.Fprintln(w, "set wireguard enabled on endpoint <your public address> networks <inside network>, then commit.")
		return nil
	}
	tunnel := map[string]string{"up": "up", "down": "DOWN", "starting": "starting (checked every 10 s)"}[st.Tunnel]
	fmt.Fprintf(w, "Remote access VPN (WireGuard): on, tunnel %s\n", tunnel)
	if st.Error != "" {
		fmt.Fprintf(w, "problem:     %s\n", st.Error)
	}
	fmt.Fprintf(w, "listens on:  %s udp %d\n", st.Listen, st.Port)
	fmt.Fprintf(w, "endpoint:    %s (what client configs connect to)\n", st.Endpoint)
	fmt.Fprintf(w, "tunnel:      wg0 %s\n", st.Address)
	if st.PublicKey != "" {
		fmt.Fprintf(w, "public key:  %s\n", st.PublicKey)
		if st.KeyPending {
			fmt.Fprintf(w, "             NOT APPLIED YET: the tunnel still uses %s; new device configs won't connect until it's applied (ngfwd retries every 10 s)\n", st.ActivePublicKey)
		}
	}
	fmt.Fprintf(w, "devices:     %d, %d connected (show vpn peers)\n", len(st.Peers), st.Connected)
	return nil
}

func writeVPNPeers(w io.Writer, st vpnStatus) error {
	if len(st.Peers) == 0 {
		fmt.Fprintln(w, "No devices. Add one: request vpn peer add NAME user USER")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tUSER\tADDRESS\tSTATE\tFROM\tLAST HANDSHAKE\tRECEIVED\tSENT")
	for _, p := range st.Peers {
		state := p.State
		if p.Why != "" {
			state += " (" + p.Why + ")"
		}
		hs := "never"
		if p.LastHandshake != nil {
			hs = time.Since(*p.LastHandshake).Round(time.Second).String() + " ago"
		}
		from := p.Endpoint
		if from == "" {
			from = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, p.User, p.Address, state, from, hs, humanBytes(p.RxBytes), humanBytes(p.TxBytes))
	}
	return tw.Flush()
}

type vpnPeerAdded struct {
	Peer struct {
		Name      string `json:"name"`
		User      string `json:"user"`
		Address   string `json:"address"`
		PublicKey string `json:"public_key"`
	} `json:"peer"`
	Config string `json:"config"`
	OwnKey bool   `json:"own_key"`
	Note   string `json:"note"`
}

// requestVPN: request vpn peer add|rekey ..., request vpn server rekey.
func requestVPN(args []string, in io.Reader) error {
	const usage = "request vpn peer add NAME user USER [address IP] [public-key KEY] | peer rekey NAME | server rekey"
	switch {
	case len(args) == 2 && args[0] == "server" && args[1] == "rekey":
		fmt.Println("Every device's config stops working and must be issued again (request vpn peer rekey NAME).")
		if !confirmLine(in, "Replace the server key?") {
			fmt.Println("not replaced")
			return nil
		}
		out, err := call("POST", "/v1/vpn/server/rekey", nil)
		if err != nil {
			return err
		}
		var r struct {
			PublicKey string `json:"public_key"`
			Applied   bool   `json:"applied"`
			Warning   string `json:"warning"`
		}
		json.Unmarshal(out, &r)
		fmt.Printf("New server public key: %s\n", r.PublicKey)
		if r.Applied {
			fmt.Println("The tunnel uses it now.")
		} else {
			fmt.Println("NOT APPLIED YET: " + r.Warning)
		}
		return nil
	case len(args) == 3 && args[0] == "peer" && args[1] == "rekey":
		return addPeer(map[string]any{"name": args[2], "rekey": true})
	case len(args) >= 3 && args[0] == "peer" && args[1] == "add":
		req := map[string]any{"name": args[2]}
		rest := args[3:]
		for len(rest) >= 2 {
			switch rest[0] {
			case "user":
				req["user"] = rest[1]
			case "address":
				req["address"] = rest[1]
			case "public-key":
				req["public_key"] = rest[1]
			default:
				return fmt.Errorf("%s", usage)
			}
			rest = rest[2:]
		}
		if len(rest) != 0 || req["user"] == nil {
			return fmt.Errorf("%s", usage)
		}
		return addPeer(req)
	}
	return fmt.Errorf("%s", usage)
}

func addPeer(req map[string]any) error {
	body, _ := json.Marshal(req)
	out, err := call("POST", "/v1/vpn/peers", body)
	if err != nil {
		return err
	}
	var r vpnPeerAdded
	if err := json.Unmarshal(out, &r); err != nil {
		return err
	}
	fmt.Printf("Device %s (user %s, tunnel address %s) is in the candidate.\n\n", r.Peer.Name, r.Peer.User, r.Peer.Address)
	fmt.Println("---- WireGuard config: save it as " + r.Peer.Name + ".conf, or import it ----")
	fmt.Print(r.Config)
	fmt.Println("---- end ----")
	if !r.OwnKey {
		// qrencode runs with fixed arguments and the config on stdin.
		if qr, err := wireguard.QR(context.Background(), r.Config, wireguard.QRTerminal); err == nil {
			fmt.Println("\nOr scan this with the WireGuard app:")
			fmt.Print(qr)
		} else {
			fmt.Printf("\n(no QR code: %v)\n", err)
		}
	}
	fmt.Println("\n" + r.Note)
	return nil
}
