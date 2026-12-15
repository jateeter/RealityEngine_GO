package lanetls

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// A stand-in for RealityEngine_CI's tls_front.py --egress, a named test fixture:
// a loopback mTLS listener that takes `CONNECT host:port`, opens TLS to the peer
// with the lane material, answers 200 and relays bytes. It records each target.
type fakeRelay struct {
	addr    string
	mu      sync.Mutex
	targets []string
}

func newFakeRelay(t *testing.T, p *pki) *fakeRelay {
	t.Helper()
	srvCfg, err := p.material(p.server).Server()
	if err != nil {
		t.Fatal(err)
	}
	upCfg, err := p.material(p.server).Client()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r := &fakeRelay{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(c, upCfg)
		}
	}()
	return r
}

func (r *fakeRelay) serve(c net.Conn, upCfg *tls.Config) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
		return
	}
	r.mu.Lock()
	r.targets = append(r.targets, req.Host)
	r.mu.Unlock()
	host, _, _ := net.SplitHostPort(req.Host)
	cfg := upCfg.Clone()
	cfg.ServerName = host
	up, err := tls.Dial("tcp", req.Host, cfg)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

func TestEgressSendsLaneCallsThroughTheRelay(t *testing.T) {
	p := newPKI(t)
	cfg, err := p.material(p.server).Server()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	peer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })}
	go func() { _ = peer.Serve(ln) }()
	t.Cleanup(func() { _ = peer.Close() })
	relay := newFakeRelay(t, p)

	client := func() (*http.Client, error) {
		c, err := p.material(p.client).Client()
		if err != nil {
			return nil, err
		}
		tr := &http.Transport{TLSClientConfig: c}
		if err := UseEgress(tr); err != nil {
			return nil, err
		}
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}, nil
	}

	t.Setenv(EgressEnv, relay.addr)
	c, err := client()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the second call reuses the kept-alive hop or dials anew; both pass
		resp, err := c.Get("https://" + ln.Addr().String() + "/")
		if err != nil {
			t.Fatalf("a lane call through the relay: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "ok" {
			t.Fatalf("body %q", body)
		}
	}
	relay.mu.Lock()
	got := append([]string(nil), relay.targets...)
	relay.mu.Unlock()
	if len(got) == 0 || got[0] != ln.Addr().String() {
		t.Fatalf("the relay was asked for %v, want %s", got, ln.Addr())
	}

	// A peer the relay cannot reach is the relay's refusal, named.
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	_ = dead.Close()
	if _, err := c.Get("https://" + deadAddr + "/"); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("an unreachable peer must surface the relay's 502, got %v", err)
	}

	// Unset, the transport dials the peer itself, as before.
	t.Setenv(EgressEnv, "")
	c, err = client()
	if err != nil {
		t.Fatal(err)
	}
	if c.Transport.(*http.Transport).DialTLSContext != nil {
		t.Fatal("without RE_TLS_EGRESS the transport must be left alone")
	}
}

func TestEgressIsLoopbackOnlyAndNeedsTheLaneMaterial(t *testing.T) {
	for _, v := range []string{"10.0.0.5:9000", "example.org:9000", "localhost:9000", "127.0.0.1", "[::1]"} {
		t.Setenv(EgressEnv, v)
		if _, err := EgressFromEnvironment(); err == nil {
			t.Errorf("%q must be refused", v)
		}
	}
	for _, v := range []string{"127.0.0.1:9000", "[::1]:9000"} {
		t.Setenv(EgressEnv, v)
		if got, err := EgressFromEnvironment(); err != nil || got != v {
			t.Errorf("%q: %q, %v", v, got, err)
		}
	}
	t.Setenv(EgressEnv, "127.0.0.1:9000")
	if err := UseEgress(&http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}); err == nil {
		t.Fatal("RE_TLS_EGRESS without the lane's material must be refused")
	}
}
