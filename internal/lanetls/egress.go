package lanetls

// Egress: Go's outbound lane calls through an OpenSSL relay (RealityEngine_GO#76;
// owner, 2026-12-14).
//
// Owner, 2026-12-14: mTLS is the required standard, and every endpoint offers
// the lifecycle library's signature list (transport-profile/signature-algorithms),
// never its TLS library's default. crypto/tls has no setting for the schemes a
// ClientHello offers: Go 1.27 offers ML-DSA first, and SHA-1 in
// signature_algorithms_cert. So on the lane Go does not speak TLS to a peer
// itself, outbound as inbound. RE_TLS_EGRESS names a loopback relay
// (RealityEngine_CI scripts/lib/tls_front.py --egress) that holds this
// instance's certificate. Each connection is a loopback mTLS hop to the relay
// carrying `CONNECT host:port`; the relay opens the TLS to the peer at the
// profile, presents the instance certificate, and verifies the peer against the
// lane CA, its name and the CRL. The request then travels inside the loopback
// hop, as the inbound front's upstream does.

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

// EgressEnv names the relay's loopback host:port.
const EgressEnv = "RE_TLS_EGRESS"

// EgressFromEnvironment is RE_TLS_EGRESS: "" when unset, an error when it is
// not host:port on a loopback IP address. The relay holds the instance's key,
// so it is never reached off the host.
func EgressFromEnvironment() (string, error) {
	v := os.Getenv(EgressEnv)
	if v == "" {
		return "", nil
	}
	host, port, err := net.SplitHostPort(v)
	if err != nil || port == "" {
		return "", fmt.Errorf("%s must be host:port, got %q", EgressEnv, v)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("%s must name a loopback IP address, got %q", EgressEnv, v)
	}
	return v, nil
}

// UseEgress sends t's TLS connections through the relay when RE_TLS_EGRESS is
// set, and leaves t alone when it is not. t.TLSClientConfig must be the lane's
// client configuration (Material.Client): it carries the loopback hop, which
// presents the instance certificate and verifies the relay against the lane CA.
// A transport for plaintext URLs is unaffected, since only https dials use
// DialTLSContext.
func UseEgress(t *http.Transport) error {
	relay, err := EgressFromEnvironment()
	if err != nil || relay == "" {
		return err
	}
	if t.TLSClientConfig == nil || len(t.TLSClientConfig.Certificates) == 0 {
		return errors.New(EgressEnv + " is set without the lane's TLS material (RE_TLS_CERT, RE_TLS_KEY, RE_TLS_CA)")
	}
	relayHost, _, _ := net.SplitHostPort(relay)
	hop := t.TLSClientConfig.Clone()
	hop.ServerName = relayHost
	hop.NextProtos = nil
	t.DialTLSContext = func(ctx context.Context, _, target string) (net.Conn, error) {
		return dialEgress(ctx, relay, hop, target)
	}
	// HTTP/1.1 inside the hop: the relay negotiates no ALPN with the peer.
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	return nil
}

func dialEgress(ctx context.Context, relay string, hop *tls.Config, target string) (net.Conn, error) {
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", relay)
	if err != nil {
		return nil, fmt.Errorf("egress relay %s: %w", relay, err)
	}
	c := tls.Client(raw, hop)
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if err := c.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("egress relay %s: %w", relay, err)
	}
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("egress relay %s: %w", relay, err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("egress relay %s: %w", relay, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = c.Close()
		return nil, fmt.Errorf("egress relay %s refused %s: %s", relay, target, resp.Status)
	}
	_ = c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: c, r: br}, nil
	}
	return c, nil
}

// bufferedConn keeps bytes the CONNECT response read past its headers.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }
