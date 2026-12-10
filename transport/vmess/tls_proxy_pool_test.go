package vmess_test

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/transport/vmess"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/tls"
	"github.com/miekg/dns"
)

type fakeBaseResolver struct {
	mu  sync.Mutex
	ips map[string][]netip.Addr
}

func newFakeBaseResolver(hostIPs map[string][]netip.Addr) *fakeBaseResolver {
	copied := make(map[string][]netip.Addr, len(hostIPs))
	for k, v := range hostIPs {
		cp := make([]netip.Addr, len(v))
		copy(cp, v)
		copied[k] = cp
	}
	return &fakeBaseResolver{ips: copied}
}

func (f *fakeBaseResolver) lookup(host string) ([]netip.Addr, error) {
	f.mu.Lock()
	ips := f.ips[host]
	f.mu.Unlock()
	if len(ips) == 0 {
		return nil, resolver.ErrIPNotFound
	}
	out := make([]netip.Addr, len(ips))
	copy(out, ips)
	return out, nil
}

func (f *fakeBaseResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.lookup(host)
}

func (f *fakeBaseResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := f.lookup(host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			out = append(out, ip.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, resolver.ErrIPNotFound
	}
	return out, nil
}

func (f *fakeBaseResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := f.lookup(host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, ip := range ips {
		if ip.Unmap().Is6() {
			out = append(out, ip.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, resolver.ErrIPNotFound
	}
	return out, nil
}

func (f *fakeBaseResolver) LookupIPUncached(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.LookupIP(ctx, host)
}

func (f *fakeBaseResolver) LookupIPv4Uncached(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.LookupIPv4(ctx, host)
}

func (f *fakeBaseResolver) LookupIPv6Uncached(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.LookupIPv6(ctx, host)
}

func (f *fakeBaseResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	return nil, nil
}

func (f *fakeBaseResolver) ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeBaseResolver) Invalid() bool    { return true }
func (f *fakeBaseResolver) ClearCache()      {}
func (f *fakeBaseResolver) ResetConnection() {}

var (
	_ resolver.Resolver         = (*fakeBaseResolver)(nil)
	_ resolver.UncachedResolver = (*fakeBaseResolver)(nil)
)

type activeConnTracker struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func newActiveConnTracker() *activeConnTracker {
	return &activeConnTracker{conns: make(map[net.Conn]struct{})}
}

func (ct *activeConnTracker) add(c net.Conn) {
	ct.mu.Lock()
	ct.conns[c] = struct{}{}
	ct.mu.Unlock()
}

func (ct *activeConnTracker) remove(c net.Conn) {
	ct.mu.Lock()
	delete(ct.conns, c)
	ct.mu.Unlock()
}

func (ct *activeConnTracker) closeAll() {
	ct.mu.Lock()
	conns := make([]net.Conn, 0, len(ct.conns))
	for c := range ct.conns {
		conns = append(conns, c)
	}
	ct.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func newSelfSignedTLSConfig(t *testing.T, serverName string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName, "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create self-signed cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
		NextProtos: []string{"http/1.1"},
	}
}

func startLocalServer(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	tracker := newActiveConnTracker()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tracker.add(c)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					tracker.remove(conn)
					_ = conn.Close()
				}()
				handler(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		tracker.closeAll()
		wg.Wait()
	})
	return ln.Addr().String()
}

func startBrokenRSTServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	addr := startLocalServer(t, func(conn net.Conn) {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		if n, _ := conn.Read(b[:]); n > 0 {
			handshakes.Add(1)
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
		}
	})
	return addr, &handshakes
}

func startBrokenEOFServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	addr := startLocalServer(t, func(conn net.Conn) {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [4096]byte
		if n, _ := conn.Read(b[:]); n > 0 {
			handshakes.Add(1)
		}
	})
	return addr, &handshakes
}

func startStalledServer(t *testing.T) (string, <-chan struct{}, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	clientHelloCh := make(chan struct{}, 16)
	addr := startLocalServer(t, func(conn net.Conn) {
		var b [1]byte
		if n, _ := conn.Read(b[:]); n > 0 {
			handshakes.Add(1)
			select {
			case clientHelloCh <- struct{}{}:
			default:
			}
			_, _ = io.Copy(io.Discard, conn)
		}
	})
	return addr, clientHelloCh, &handshakes
}

func startHealthyTLSServer(t *testing.T, tlsCfg *tls.Config) (string, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	addr := startLocalServer(t, func(conn net.Conn) {
		tc := tls.Server(conn, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		handshakes.Add(1)
		_, _ = io.Copy(tc, tc)
	})
	return addr, &handshakes
}

func startHealthyWSSServer(t *testing.T, tlsCfg *tls.Config) (string, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	addr := startLocalServer(t, func(conn net.Conn) {
		tc := tls.Server(conn, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		handshakes.Add(1)
		br := bufio.NewReader(tc)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		accept := N.GetWebSocketSecAccept(req.Header.Get("Sec-WebSocket-Key"))
		_, err = fmt.Fprintf(
			tc,
			"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
			accept,
		)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, br)
	})
	return addr, &handshakes
}

type routeTarget struct {
	addr  string
	delay time.Duration
}

func newRoutingNetDialer(routes map[netip.Addr]routeTarget) dialer.NetDialer {
	return dialer.NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return nil, err
		}
		target, ok := routes[ip.Unmap()]
		if !ok {
			return nil, fmt.Errorf("unexpected test ip %s", ip)
		}
		if target.delay > 0 {
			timer := time.NewTimer(target.delay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			}
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target.addr)
	})
}

func newTestPoolConfig() resolver.ProxyIPPoolConfig {
	cfg := resolver.DefaultProxyIPPoolConfig()
	cfg.Enable = true
	cfg.SampleCount = 1
	cfg.SampleInterval = 10 * time.Millisecond
	cfg.MinPoolSize = 1
	cfg.ProbeTimeout = 150 * time.Millisecond
	cfg.ProbeAttempts = 1
	cfg.BaseCooldown = 10 * time.Second
	cfg.MaxCooldown = 30 * time.Second
	cfg.RaceCount = 3
	cfg.RaceStaggerDelay = 0
	return cfg
}

func containsAddr(addrs []netip.Addr, target netip.Addr) bool {
	for _, a := range addrs {
		if a.Unmap() == target.Unmap() {
			return true
		}
	}
	return false
}

// Multi-layer Upstream() wrappers simulating dialer-proxy:
// tcpTracker -> closeCallbackConn -> outbound.conn -> proxyPoolConn.
type mockOutboundConn struct{ net.Conn }

func (c *mockOutboundConn) Upstream() any { return c.Conn }

type mockCloseCallbackConn struct{ net.Conn }

func (c *mockCloseCallbackConn) Upstream() any { return c.Conn }

type mockTCPTracker struct{ net.Conn }

func (c *mockTCPTracker) Upstream() any { return c.Conn }

func TestStreamTLSConnBrokenIPFailover(t *testing.T) {
	ipA := netip.MustParseAddr("203.0.113.1")
	ipB := netip.MustParseAddr("203.0.113.2")
	const host = "relay-tls.example.test"
	const port = "443"

	realityPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate reality key: %v", err)
	}
	realityCfg := &tlsC.RealityConfig{
		PublicKey: realityPriv.PublicKey(),
	}

	tlsServerCfg := newSelfSignedTLSConfig(t, host)

	cases := []struct {
		name           string
		brokenMode     string
		clientFP       string
		reality        *tlsC.RealityConfig
		hsTimeout      time.Duration
		verifySecondOK bool
	}{
		{
			name:           "rst_abort_std_tls",
			brokenMode:     "rst",
			hsTimeout:      2 * time.Second,
			verifySecondOK: true,
		},
		{
			name:           "eof_close_utls",
			brokenMode:     "eof",
			clientFP:       "chrome",
			hsTimeout:      2 * time.Second,
			verifySecondOK: true,
		},
		{
			name:           "deadline_exceeded_std_tls",
			brokenMode:     "stall",
			hsTimeout:      80 * time.Millisecond,
			verifySecondOK: true,
		},
		{
			name:           "reality_rst_abort",
			brokenMode:     "rst",
			clientFP:       "chrome",
			reality:        realityCfg,
			hsTimeout:      2 * time.Second,
			verifySecondOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var brokenAddr string
			var brokenHandshakes *atomic.Int32
			switch tc.brokenMode {
			case "rst":
				brokenAddr, brokenHandshakes = startBrokenRSTServer(t)
			case "eof":
				brokenAddr, brokenHandshakes = startBrokenEOFServer(t)
			case "stall":
				brokenAddr, _, brokenHandshakes = startStalledServer(t)
			default:
				t.Fatalf("unknown brokenMode %q", tc.brokenMode)
			}

			healthyAddr, healthyHandshakes := startHealthyTLSServer(t, tlsServerCfg)

			base := newFakeBaseResolver(map[string][]netip.Addr{
				host: {ipA, ipB},
			})
			pool := resolver.NewProxyPoolResolver(base, newTestPoolConfig())
			t.Cleanup(pool.Close)

			netDialer := newRoutingNetDialer(map[netip.Addr]routeTarget{
				ipA: {addr: brokenAddr, delay: 0},
				ipB: {addr: healthyAddr, delay: 45 * time.Millisecond},
			})
			probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
				return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
			}

			dialOpts := []dialer.Option{
				dialer.WithResolver(pool),
				dialer.WithNetDialer(netDialer),
			}

			// First dial wins on fast-TCP broken IP A.
			dialCtx, dialCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer dialCancel()
			rawConn1, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(host, port), dialOpts...)
			if err != nil {
				t.Fatalf("first dial failed: %v", err)
			}
			defer rawConn1.Close()

			hsCtx, hsCancel := context.WithTimeout(context.Background(), tc.hsTimeout)
			defer hsCancel()
			tlsCfg := &vmess.TLSConfig{
				Host:              host,
				SkipCertVerify:    true,
				ClientFingerprint: tc.clientFP,
				Reality:           tc.reality,
			}
			tlsConn1, err := vmess.StreamTLSConn(hsCtx, rawConn1, tlsCfg)
			if err == nil {
				_ = tlsConn1.Close()
				t.Fatalf("expected StreamTLSConn to fail on broken IP A")
			}
			if !resolver.ProxyConnHandshakeFailed(rawConn1) {
				t.Fatalf("expected ProxyConnHandshakeFailed(rawConn1)=true after %v", err)
			}
			if brokenHandshakes.Load() == 0 {
				t.Fatalf("expected broken IP A to receive handshake attempt")
			}

			// Verify IP A entered cooldown and primary candidates now only contain IP B.
			primary, backup := pool.SelectCandidateWaves("tcp", host, port, "", []netip.Addr{ipA, ipB}, probeFn)
			if containsAddr(primary, ipA) || containsAddr(backup, ipA) {
				t.Fatalf("expected IP A to be cooled down, got primary=%v backup=%v", primary, backup)
			}
			if !containsAddr(primary, ipB) {
				t.Fatalf("expected IP B in primary candidates, got primary=%v backup=%v", primary, backup)
			}

			// Second dial must avoid cooled-down IP A and route to healthy IP B.
			brokenBefore := brokenHandshakes.Load()
			dialCtx2, dialCancel2 := context.WithTimeout(context.Background(), 2*time.Second)
			defer dialCancel2()
			rawConn2, err := dialer.DialContext(dialCtx2, "tcp", net.JoinHostPort(host, port), dialOpts...)
			if err != nil {
				t.Fatalf("second dial failed: %v", err)
			}
			defer rawConn2.Close()

			if !tc.verifySecondOK {
				// Confirm rawConn2 went to healthyAddr (IP B), not brokenAddr (IP A).
				if rawConn2.RemoteAddr().String() != healthyAddr {
					t.Fatalf("expected second dial to hit healthy IP B (%s), got %s", healthyAddr, rawConn2.RemoteAddr())
				}
				return
			}

			tlsConn2, err := vmess.StreamTLSConn(dialCtx2, rawConn2, tlsCfg)
			if err != nil {
				t.Fatalf("expected second StreamTLSConn on IP B to succeed, got %v", err)
			}
			defer tlsConn2.Close()

			if resolver.ProxyConnHandshakeFailed(rawConn2) {
				t.Fatalf("expected ProxyConnHandshakeFailed(rawConn2)=false on healthy IP B")
			}
			const ping = "ping-tls-ok"
			if _, err := tlsConn2.Write([]byte(ping)); err != nil {
				t.Fatalf("write over healthy TLS conn: %v", err)
			}
			echoBuf := make([]byte, len(ping))
			if _, err := io.ReadFull(tlsConn2, echoBuf); err != nil {
				t.Fatalf("read over healthy TLS conn: %v", err)
			}
			if string(echoBuf) != ping {
				t.Fatalf("unexpected echo: got %q, want %q", echoBuf, ping)
			}
			if healthyHandshakes.Load() == 0 {
				t.Fatalf("expected healthy IP B to complete TLS handshake")
			}
			if brokenHandshakes.Load() != brokenBefore {
				t.Fatalf("expected broken IP A not to receive second handshake attempt")
			}
		})
	}
}

func TestStreamTLSConnMultiLayerUpstreamWrapper(t *testing.T) {
	ipA := netip.MustParseAddr("203.0.113.3")
	ipB := netip.MustParseAddr("203.0.113.4")
	const host = "relay-wrapped.example.test"
	const port = "443"

	brokenAddr, brokenHandshakes := startBrokenRSTServer(t)
	healthyAddr, healthyHandshakes := startHealthyTLSServer(t, newSelfSignedTLSConfig(t, host))

	base := newFakeBaseResolver(map[string][]netip.Addr{
		host: {ipA, ipB},
	})
	pool := resolver.NewProxyPoolResolver(base, newTestPoolConfig())
	t.Cleanup(pool.Close)

	netDialer := newRoutingNetDialer(map[netip.Addr]routeTarget{
		ipA: {addr: brokenAddr, delay: 0},
		ipB: {addr: healthyAddr, delay: 45 * time.Millisecond},
	})
	probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
	}
	dialOpts := []dialer.Option{
		dialer.WithResolver(pool),
		dialer.WithNetDialer(netDialer),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port), dialOpts...)
	if err != nil {
		t.Fatalf("first dial failed: %v", err)
	}
	defer rawConn.Close()

	// Wrap like dialer-proxy: tcpTracker -> closeCallbackConn -> outbound.conn -> DeadlineConn -> proxyPoolConn.
	wrapped := &mockTCPTracker{
		Conn: &mockCloseCallbackConn{
			Conn: &mockOutboundConn{
				Conn: N.NewDeadlineConn(rawConn),
			},
		},
	}

	tlsCfg := &vmess.TLSConfig{
		Host:           host,
		SkipCertVerify: true,
	}
	if _, err := vmess.StreamTLSConn(ctx, wrapped, tlsCfg); err == nil {
		t.Fatalf("expected wrapped StreamTLSConn to fail on broken IP A")
	}
	if !resolver.ProxyConnHandshakeFailed(wrapped) {
		t.Fatalf("expected ProxyConnHandshakeFailed(wrapped)=true through multi-layer Upstream wrappers")
	}
	if !resolver.ProxyConnHandshakeFailed(rawConn) {
		t.Fatalf("expected ProxyConnHandshakeFailed(rawConn)=true")
	}
	if brokenHandshakes.Load() == 0 {
		t.Fatalf("expected broken IP A to be contacted")
	}

	primary, backup := pool.SelectCandidateWaves("tcp", host, port, "", []netip.Addr{ipA, ipB}, probeFn)
	if containsAddr(primary, ipA) || containsAddr(backup, ipA) {
		t.Fatalf("expected IP A cooled down through wrappers, got primary=%v backup=%v", primary, backup)
	}

	rawConn2, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port), dialOpts...)
	if err != nil {
		t.Fatalf("second dial failed: %v", err)
	}
	defer rawConn2.Close()

	wrapped2 := &mockTCPTracker{
		Conn: &mockCloseCallbackConn{
			Conn: &mockOutboundConn{Conn: rawConn2},
		},
	}
	tlsConn2, err := vmess.StreamTLSConn(ctx, wrapped2, tlsCfg)
	if err != nil {
		t.Fatalf("expected second wrapped StreamTLSConn on IP B to succeed, got %v", err)
	}
	defer tlsConn2.Close()

	const ping = "wrapped-ok"
	if _, err := tlsConn2.Write([]byte(ping)); err != nil {
		t.Fatalf("write over wrapped TLS conn: %v", err)
	}
	echoBuf := make([]byte, len(ping))
	if _, err := io.ReadFull(tlsConn2, echoBuf); err != nil {
		t.Fatalf("read over wrapped TLS conn: %v", err)
	}
	if string(echoBuf) != ping {
		t.Fatalf("unexpected echo: got %q, want %q", echoBuf, ping)
	}
	if healthyHandshakes.Load() == 0 {
		t.Fatalf("expected healthy IP B to complete TLS handshake")
	}
}

func TestStreamTLSConnCallerCanceledDoesNotPenalize(t *testing.T) {
	ipA := netip.MustParseAddr("203.0.113.5")
	ipB := netip.MustParseAddr("203.0.113.6")
	const host = "relay-cancel.example.test"
	const port = "443"

	stalledAddr, clientHelloCh, _ := startStalledServer(t)
	healthyAddr, _ := startHealthyTLSServer(t, newSelfSignedTLSConfig(t, host))

	base := newFakeBaseResolver(map[string][]netip.Addr{
		host: {ipA, ipB},
	})
	pool := resolver.NewProxyPoolResolver(base, newTestPoolConfig())
	t.Cleanup(pool.Close)

	netDialer := newRoutingNetDialer(map[netip.Addr]routeTarget{
		ipA: {addr: stalledAddr, delay: 0},
		ipB: {addr: healthyAddr, delay: 45 * time.Millisecond},
	})
	probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
	}
	dialOpts := []dialer.Option{
		dialer.WithResolver(pool),
		dialer.WithNetDialer(netDialer),
	}

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dialCancel()
	rawConn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(host, port), dialOpts...)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer rawConn.Close()

	hsCtx, hsCancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, hsErr := vmess.StreamTLSConn(hsCtx, rawConn, &vmess.TLSConfig{
			Host:           host,
			SkipCertVerify: true,
		})
		errCh <- hsErr
	}()

	select {
	case <-clientHelloCh:
	case <-time.After(2 * time.Second):
		hsCancel()
		t.Fatal("timed out waiting for ClientHello on stalled server")
	}
	hsCancel()

	select {
	case err = <-errCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for StreamTLSConn to abort after cancel")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if resolver.ProxyConnHandshakeFailed(rawConn) {
		t.Fatalf("expected ProxyConnHandshakeFailed=false when caller canceled ctx")
	}

	primary, _ := pool.SelectCandidateWaves("tcp", host, port, "", []netip.Addr{ipA, ipB}, probeFn)
	if !containsAddr(primary, ipA) {
		t.Fatalf("expected IP A to remain unpenalized in primary candidates, got primary=%v", primary)
	}
}

func TestStreamTLSConnPreWireConfigErrorDoesNotPenalize(t *testing.T) {
	ipA := netip.MustParseAddr("203.0.113.7")
	ipB := netip.MustParseAddr("203.0.113.8")
	const host = "relay-config-err.example.test"
	const port = "443"

	healthyAddrA, _ := startHealthyTLSServer(t, newSelfSignedTLSConfig(t, host))
	healthyAddrB, _ := startHealthyTLSServer(t, newSelfSignedTLSConfig(t, host))

	realityPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate reality key: %v", err)
	}

	base := newFakeBaseResolver(map[string][]netip.Addr{
		host: {ipA, ipB},
	})
	pool := resolver.NewProxyPoolResolver(base, newTestPoolConfig())
	t.Cleanup(pool.Close)

	netDialer := newRoutingNetDialer(map[netip.Addr]routeTarget{
		ipA: {addr: healthyAddrA, delay: 0},
		ipB: {addr: healthyAddrB, delay: 45 * time.Millisecond},
	})
	probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
	}
	dialOpts := []dialer.Option{
		dialer.WithResolver(pool),
		dialer.WithNetDialer(netDialer),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Case 1: REALITY without client-fingerprint (local pre-wire error).
	rawConn1, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port), dialOpts...)
	if err != nil {
		t.Fatalf("dial 1 failed: %v", err)
	}
	defer rawConn1.Close()

	_, err = vmess.StreamTLSConn(ctx, rawConn1, &vmess.TLSConfig{
		Host: host,
		Reality: &tlsC.RealityConfig{
			PublicKey: realityPriv.PublicKey(),
		},
	})
	if err == nil || !strings.Contains(err.Error(), "client-fingerprint") {
		t.Fatalf("expected missing client-fingerprint error, got %v", err)
	}
	if resolver.ProxyConnHandshakeFailed(rawConn1) {
		t.Fatalf("expected ProxyConnHandshakeFailed=false on REALITY pre-wire config error")
	}

	// Case 2: invalid TLS certificate/private key (ToStdConfig pre-wire error).
	rawConn2, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port), dialOpts...)
	if err != nil {
		t.Fatalf("dial 2 failed: %v", err)
	}
	defer rawConn2.Close()

	_, err = vmess.StreamTLSConn(ctx, rawConn2, &vmess.TLSConfig{
		Host:        host,
		Certificate: "not-a-valid-pem-cert",
		PrivateKey:  "not-a-valid-pem-key",
	})
	if err == nil {
		t.Fatalf("expected ToStdConfig error for invalid certificate")
	}
	if resolver.ProxyConnHandshakeFailed(rawConn2) {
		t.Fatalf("expected ProxyConnHandshakeFailed=false on ToStdConfig pre-wire error")
	}

	primary, _ := pool.SelectCandidateWaves("tcp", host, port, "", []netip.Addr{ipA, ipB}, probeFn)
	if !containsAddr(primary, ipA) {
		t.Fatalf("expected IP A NOT penalized after pre-wire config errors, got primary=%v", primary)
	}
}

func TestStreamWebsocketConnTLSFailureCoolsDownIP(t *testing.T) {
	ipA := netip.MustParseAddr("203.0.113.9")
	ipB := netip.MustParseAddr("203.0.113.10")
	const host = "relay-wss.example.test"
	const port = "443"

	tlsServerCfg := newSelfSignedTLSConfig(t, host)

	for _, clientFP := range []string{"", "chrome"} {
		name := "std_tls"
		if clientFP != "" {
			name = "utls_" + clientFP
		}
		t.Run(name, func(t *testing.T) {
			brokenAddr, brokenHandshakes := startBrokenRSTServer(t)
			healthyAddr, healthyHandshakes := startHealthyWSSServer(t, tlsServerCfg)

			base := newFakeBaseResolver(map[string][]netip.Addr{
				host: {ipA, ipB},
			})
			pool := resolver.NewProxyPoolResolver(base, newTestPoolConfig())
			t.Cleanup(pool.Close)

			netDialer := newRoutingNetDialer(map[netip.Addr]routeTarget{
				ipA: {addr: brokenAddr, delay: 0},
				ipB: {addr: healthyAddr, delay: 45 * time.Millisecond},
			})
			probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
				return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
			}
			dialOpts := []dialer.Option{
				dialer.WithResolver(pool),
				dialer.WithNetDialer(netDialer),
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			wsCfg := &vmess.WebsocketConfig{
				Host:              host,
				Port:              port,
				Path:              "/ws",
				Headers:           mhttp.Header{},
				TLS:               true,
				TLSConfig:         &tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
				ClientFingerprint: clientFP,
			}

			rawConn1, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port), dialOpts...)
			if err != nil {
				t.Fatalf("first dial failed: %v", err)
			}
			defer rawConn1.Close()

			if _, err := vmess.StreamWebsocketConn(ctx, rawConn1, wsCfg); err == nil {
				t.Fatalf("expected StreamWebsocketConn to fail on broken IP A")
			}
			if !resolver.ProxyConnHandshakeFailed(rawConn1) {
				t.Fatalf("expected ProxyConnHandshakeFailed(rawConn1)=true for WSS TLS failure")
			}
			if brokenHandshakes.Load() == 0 {
				t.Fatalf("expected broken IP A to receive TLS handshake")
			}

			primary, backup := pool.SelectCandidateWaves("tcp", host, port, "", []netip.Addr{ipA, ipB}, probeFn)
			if containsAddr(primary, ipA) || containsAddr(backup, ipA) {
				t.Fatalf("expected IP A cooled down after WSS TLS failure, got primary=%v backup=%v", primary, backup)
			}

			rawConn2, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port), dialOpts...)
			if err != nil {
				t.Fatalf("second dial failed: %v", err)
			}
			defer rawConn2.Close()

			wsConn2, err := vmess.StreamWebsocketConn(ctx, rawConn2, wsCfg)
			if err != nil {
				t.Fatalf("expected second StreamWebsocketConn on IP B to succeed, got %v", err)
			}
			defer wsConn2.Close()

			if resolver.ProxyConnHandshakeFailed(rawConn2) {
				t.Fatalf("expected ProxyConnHandshakeFailed(rawConn2)=false on healthy WSS IP B")
			}
			if healthyHandshakes.Load() == 0 {
				t.Fatalf("expected healthy WSS IP B to complete handshake")
			}
		})
	}
}
