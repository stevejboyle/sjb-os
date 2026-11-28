package netfetch

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func get(t *testing.T, c *http.Client, url string, hdr map[string]string) (string, error) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := Get(c, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), nil
}

func TestHTTPSOnly(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "plain") }))
	defer plain.Close()
	var sawAuth string
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		io.WriteString(w, "other origin")
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			io.WriteString(w, "ok")
		case "/to-https":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/to-http":
			http.Redirect(w, r, plain.URL+"/x", http.StatusFound)
		case "/to-creds":
			http.Redirect(w, r, strings.Replace(other.URL, "https://", "https://user:pw@", 1)+"/x", http.StatusFound)
		case "/to-other":
			http.Redirect(w, r, other.URL+"/x", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	}))
	defer srv.Close()
	// A custom client whose own redirect policy would follow anything:
	// Client replaces it.
	base := srv.Client()
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	c := Client(base, 10*time.Second)

	if b, err := get(t, c, srv.URL+"/ok", nil); err != nil || b != "ok" {
		t.Errorf("direct https: %q %v", b, err)
	}
	if b, err := get(t, c, srv.URL+"/to-https", nil); err != nil || b != "ok" {
		t.Errorf("https to https: %q %v", b, err)
	}
	if b, err := get(t, c, srv.URL+"/to-other", map[string]string{"Authorization": "Bearer secret"}); err != nil || b != "other origin" {
		t.Errorf("https redirect to another https origin: %q %v", b, err)
	} else if sawAuth != "" {
		t.Errorf("credentials sent to another host: %q", sawAuth)
	}
	for path, want := range map[string]string{
		"/to-http":  "downloads must use https",
		"/to-creds": "holds credentials",
		"/loop":     "more than 5 redirects",
	} {
		if _, err := get(t, c, srv.URL+path, nil); err == nil || !errors.Is(err, ErrInsecure) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
	// The first URL is checked too.
	if _, err := get(t, c, plain.URL, nil); !errors.Is(err, ErrInsecure) {
		t.Errorf("plain http: %v", err)
	}
	// Certificates are still verified: a client that doesn't trust the
	// test CA refuses the server.
	if _, err := get(t, Client(nil, 5*time.Second), srv.URL+"/ok", nil); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("untrusted certificate: %v", err)
	}
	if c.CheckRedirect == nil || base.CheckRedirect == nil {
		t.Error("the base client was changed or the policy dropped")
	}
}
