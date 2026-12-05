package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestNewServerTimeouts(t *testing.T) {
	s := newServer(":0", http.NotFoundHandler())
	if s.IdleTimeout != serverIdleTimeout || s.IdleTimeout <= 0 || s.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("timeouts: idle %v, header %v", s.IdleTimeout, s.ReadHeaderTimeout)
	}
}

// An idle keep-alive connection is closed by the server, not kept for good.
func TestIdleConnectionClosed(t *testing.T) {
	s := newServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	s.IdleTimeout = 200 * time.Millisecond // the same server, a test-sized limit
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve(ln)
	defer s.Close()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.Close {
		t.Fatal("the server closed after the response: not a keep-alive test")
	}
	// Now idle: the server must close the connection well within 5 s.
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("idle connection not closed by the server: %v", err)
	}
}
