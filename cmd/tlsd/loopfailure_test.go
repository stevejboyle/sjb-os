package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stevejboyle/sjb-os/internal/decrypt"
	"github.com/stevejboyle/sjb-os/internal/logs"
)

// A loop leg whose address is still in use (an earlier leg's TIME_WAIT) is a
// failure, not the security rules blocking the connection.
func TestLoopFailure(t *testing.T) {
	inUse := &net.OpError{Op: "dial", Net: "tcp4", Err: &net.AddrError{}}
	inUse.Err = fmt.Errorf("connect: %w", syscall.EADDRNOTAVAIL)
	for _, c := range []struct {
		err  error
		want string
	}{
		{inUse, logs.DecFailed},
		{fmt.Errorf("x: %w", syscall.EADDRINUSE), logs.DecFailed},
		{fmt.Errorf("the loop's far end never saw the connection"), logs.DecFailed},
		{&net.OpError{Op: "dial", Net: "tcp4", Err: os.ErrDeadlineExceeded}, logs.DecFailed}, // timed out: no rule decided
		{fmt.Errorf("dial: %w", syscall.ECONNREFUSED), logs.DecBlocked},
	} {
		if got, reason := loopFailure(c.err); got != c.want {
			t.Errorf("%v: %s (%s), want %s", c.err, got, reason, c.want)
		}
	}
}

// A loop leg that meets an earlier leg's TIME_WAIT is tried once more after a
// pause; a second failure is logged as failed, never as blocked.
func TestLoopRetriesAddressInUse(t *testing.T) {
	for _, c := range []struct {
		name     string
		failures int
		want     string
	}{
		{"once", 1, logs.DecDecrypted},
		{"twice", 2, logs.DecFailed},
	} {
		t.Run(c.name, func(t *testing.T) {
			pki := newPKI(t)
			h := newHarness(t, decrypt.ModeDecrypt, pki.leaf(t, "shop.example", time.Now().Add(48*time.Hour)), pki, defaultRule)
			h.p.loopRetryWait = 10 * time.Millisecond
			dial, calls := h.p.dialLoop, 0
			h.p.dialLoop = func(ctx context.Context, client, server netip.AddrPort, dscp int) (net.Conn, error) {
				calls++
				if calls <= c.failures {
					return nil, &net.OpError{Op: "dial", Net: "tcp4", Err: fmt.Errorf("connect: %w", syscall.EADDRNOTAVAIL)}
				}
				return dial(ctx, client, server, dscp)
			}
			body, _, err := h.get(t, "shop.example", roots(h.cas.Trusted.Cert), "/x")
			ev := h.event(t)
			if ev.Decision != c.want || calls != 2 {
				t.Fatalf("decision %s (%s), %d dials; want %s after 2", ev.Decision, ev.Reason, calls, c.want)
			}
			if c.want == logs.DecDecrypted && (err != nil || body != "upstream saw GET /x") {
				t.Fatalf("after the retry: %q, %v", body, err)
			}
			if c.want == logs.DecFailed && (err == nil || !strings.Contains(ev.Reason, "still in use")) {
				t.Fatalf("client err %v, reason %q", err, ev.Reason)
			}
		})
	}
}

// A new connection for a client address and port resets a loop that tlsd
// still holds for them (a leg left hanging keeps the address taken).
func TestNewConnectionResetsStaleLoop(t *testing.T) {
	p := &proxy{}
	p.dialLoop = func(ctx context.Context, client, server netip.AddrPort, dscp int) (net.Conn, error) {
		a, b := net.Pipe()
		ch, _ := p.pending.Load(client.String() + ">" + server.String())
		ch.(chan net.Conn) <- b
		return a, nil
	}
	client, server := netip.MustParseAddrPort("10.87.0.2:40000"), netip.MustParseAddrPort("10.88.0.2:443")
	lc1, ls1, err := p.openLoop(context.Background(), client, server, 0)
	if err != nil {
		t.Fatal(err)
	}
	stale := make(chan error, 2)
	for _, c := range []net.Conn{lc1, ls1} {
		go func(c net.Conn) { _, err := c.Read(make([]byte, 1)); stale <- err }(c)
	}
	lc2, ls2, err := p.openLoop(context.Background(), client, server, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-stale:
		case <-time.After(2 * time.Second):
			t.Fatal("the stale loop wasn't reset")
		}
	}
	// The new pair works, and closing it releases its entry; the stale
	// pair's late close doesn't remove the new one's.
	go ls2.Write([]byte("x"))
	if _, err := lc2.Read(make([]byte, 1)); err != nil {
		t.Fatalf("new loop: %v", err)
	}
	lc1.Close()
	if _, ok := p.live.Load(client.String() + ">" + server.String()); !ok {
		t.Fatal("the stale pair's close removed the new pair's entry")
	}
	lc2.Close()
	ls2.Close()
	if _, ok := p.live.Load(client.String() + ">" + server.String()); ok {
		t.Fatal("entry left after the loop closed")
	}
}

// At stop every loop leg is reset, so no closing socket keeps a client's
// address and port taken for the next tlsd.
func TestStopResetsLoops(t *testing.T) {
	p := &proxy{}
	p.dialLoop = func(ctx context.Context, client, server netip.AddrPort, dscp int) (net.Conn, error) {
		a, b := net.Pipe()
		ch, _ := p.pending.Load(client.String() + ">" + server.String())
		ch.(chan net.Conn) <- b
		return a, nil
	}
	server := netip.MustParseAddrPort("10.88.0.2:443")
	var legs []net.Conn
	for _, port := range []uint16{40001, 40002} {
		lc, ls, err := p.openLoop(context.Background(), netip.AddrPortFrom(netip.MustParseAddr("10.87.0.2"), port), server, 0)
		if err != nil {
			t.Fatal(err)
		}
		legs = append(legs, lc, ls)
	}
	if n := p.resetLoops(); n != 2 {
		t.Fatalf("reset %d pairs, want 2", n)
	}
	for _, c := range legs {
		c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a leg is still open after the stop: %v", err)
		}
	}
	if n := p.resetLoops(); n != 0 {
		t.Fatalf("pairs left: %d", n)
	}
}
