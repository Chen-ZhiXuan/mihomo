package outbound

import (
	"bufio"
	"context"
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

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/vless"

	"github.com/metacubex/tls"
	"github.com/miekg/dns"
)

type vlessFakeBaseResolver struct {
	mu  sync.Mutex
	ips map[string][]netip.Addr
}

func newVlessFakeBaseResolver(hostIPs map[string][]netip.Addr) *vlessFakeBaseResolver {
	copied := make(map[string][]netip.Addr, len(hostIPs))
	for k, v := range hostIPs {
		cp := make([]netip.Addr, len(v))
		copy(cp, v)
		copied[k] = cp
	}
	return &vlessFakeBaseResolver{ips: copied}
}

func (f *vlessFakeBaseResolver) lookup(host string) ([]netip.Addr, error) {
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

func (f *vlessFakeBaseResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.lookup(host)
}

func (f *vlessFakeBaseResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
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

func (f *vlessFakeBaseResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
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

func (f *vlessFakeBaseResolver) LookupIPUncached(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.LookupIP(ctx, host)
}

func (f *vlessFakeBaseResolver) LookupIPv4Uncached(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.LookupIPv4(ctx, host)
}

func (f *vlessFakeBaseResolver) LookupIPv6Uncached(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.LookupIPv6(ctx, host)
}

func (f *vlessFakeBaseResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	return nil, nil
}

func (f *vlessFakeBaseResolver) ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	return nil, errors.New("not implemented")
}

func (f *vlessFakeBaseResolver) Invalid() bool    { return true }
func (f *vlessFakeBaseResolver) ClearCache()      {}
func (f *vlessFakeBaseResolver) ResetConnection() {}

var (
	_ resolver.Resolver         = (*vlessFakeBaseResolver)(nil)
	_ resolver.UncachedResolver = (*vlessFakeBaseResolver)(nil)
)

type trackedDialConn struct {
	net.Conn
	closed atomic.Int32
}

func (c *trackedDialConn) Close() error {
	c.closed.Add(1)
	return c.Conn.Close()
}

func (c *trackedDialConn) Upstream() any {
	return c.Conn
}

type countingAPIDialer struct {
	inner C.Dialer
	mu    sync.Mutex
	conns []*trackedDialConn
	dials atomic.Int32
}

func (d *countingAPIDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.dials.Add(1)
	c, err := d.inner.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	tc := &trackedDialConn{Conn: c}
	d.mu.Lock()
	d.conns = append(d.conns, tc)
	d.mu.Unlock()
	return tc, nil
}

func (d *countingAPIDialer) ListenPacket(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
	return d.inner.ListenPacket(ctx, network, address, rAddrPort)
}

func (d *countingAPIDialer) connAt(idx int) *trackedDialConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	if idx < 0 || idx >= len(d.conns) {
		return nil
	}
	return d.conns[idx]
}

type outboundRouteTarget struct {
	addr  string
	delay time.Duration
}

func newOutboundRoutingNetDialer(routes map[netip.Addr]outboundRouteTarget) dialer.NetDialer {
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
			return nil, fmt.Errorf("unexpected ip %s", ip)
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

func newOutboundTestPoolConfig() resolver.ProxyIPPoolConfig {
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

func newOutboundSelfSignedTLSConfig(t *testing.T, serverName string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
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
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
		NextProtos: []string{"http/1.1"},
	}
}

func startOutboundTestServer(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var mu sync.Mutex
	active := make(map[net.Conn]struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			active[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(active, conn)
					mu.Unlock()
					_ = conn.Close()
				}()
				handler(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		conns := make([]net.Conn, 0, len(active))
		for c := range active {
			conns = append(conns, c)
		}
		mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		wg.Wait()
	})
	return ln.Addr().String()
}

func startOutboundBrokenRSTServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	addr := startOutboundTestServer(t, func(conn net.Conn) {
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

func startOutboundStalledServer(t *testing.T) (string, <-chan struct{}, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	clientHelloCh := make(chan struct{}, 16)
	addr := startOutboundTestServer(t, func(conn net.Conn) {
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

// readVlessHeader parses a minimal VLESS client request header on a TLS stream.
func readVlessHeader(r io.Reader) error {
	var fixed [18]byte // 1 byte version + 16 bytes UUID + 1 byte addons len
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return err
	}
	if fixed[0] != vless.Version {
		return fmt.Errorf("unexpected vless version %d", fixed[0])
	}
	if addonsLen := int(fixed[17]); addonsLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(addonsLen)); err != nil {
			return err
		}
	}
	var cmd [1]byte
	if _, err := io.ReadFull(r, cmd[:]); err != nil {
		return err
	}
	if cmd[0] == vless.CommandMux {
		return nil
	}
	var portAndType [3]byte
	if _, err := io.ReadFull(r, portAndType[:]); err != nil {
		return err
	}
	switch portAndType[2] {
	case vless.AtypIPv4:
		_, err := io.CopyN(io.Discard, r, net.IPv4len)
		return err
	case vless.AtypIPv6:
		_, err := io.CopyN(io.Discard, r, net.IPv6len)
		return err
	case vless.AtypDomainName:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return err
		}
		_, err := io.CopyN(io.Discard, r, int64(l[0]))
		return err
	default:
		return fmt.Errorf("unknown vless atyp %d", portAndType[2])
	}
}

func startHealthyVlessTLSServer(t *testing.T, tlsCfg *tls.Config) (string, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	addr := startOutboundTestServer(t, func(conn net.Conn) {
		tc := tls.Server(conn, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		handshakes.Add(1)
		if err := readVlessHeader(tc); err != nil {
			return
		}
		if _, err := tc.Write([]byte{vless.Version, 0}); err != nil {
			return
		}
		_, _ = io.Copy(tc, tc)
	})
	return addr, &handshakes
}

func startTLSBadGatewayWSServer(t *testing.T, tlsCfg *tls.Config) (string, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	addr := startOutboundTestServer(t, func(conn net.Conn) {
		tc := tls.Server(conn, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		handshakes.Add(1)
		br := bufio.NewReader(tc)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(tc, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	})
	return addr, &handshakes
}

func startHealthyHTTPConnectTLSServer(t *testing.T, tlsCfg *tls.Config) (string, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	addr := startOutboundTestServer(t, func(conn net.Conn) {
		tc := tls.Server(conn, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		handshakes.Add(1)
		br := bufio.NewReader(tc)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(tc, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.Copy(tc, br)
	})
	return addr, &handshakes
}

func startHealthySocks5TLSServer(t *testing.T, tlsCfg *tls.Config) (string, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	addr := startOutboundTestServer(t, func(conn net.Conn) {
		tc := tls.Server(conn, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		handshakes.Add(1)
		// SOCKS5 method negotiation: client sends [0x05, nMethods, methods...]
		var hdr [2]byte
		if _, err := io.ReadFull(tc, hdr[:]); err != nil {
			return
		}
		if _, err := io.CopyN(io.Discard, tc, int64(hdr[1])); err != nil {
			return
		}
		if _, err := tc.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
		// SOCKS5 request: [0x05, cmd, 0x00, atyp, addr..., port(2)]
		var req [4]byte
		if _, err := io.ReadFull(tc, req[:]); err != nil {
			return
		}
		switch req[3] {
		case 0x01:
			if _, err := io.CopyN(io.Discard, tc, 4+2); err != nil {
				return
			}
		case 0x03:
			var l [1]byte
			if _, err := io.ReadFull(tc, l[:]); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, tc, int64(l[0])+2); err != nil {
				return
			}
		case 0x04:
			if _, err := io.CopyN(io.Discard, tc, 16+2); err != nil {
				return
			}
		}
		// Reply succeeded with bound addr 127.0.0.1:1080
		_, _ = tc.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38})
		_, _ = io.Copy(tc, tc)
	})
	return addr, &handshakes
}

func containsPoolAddr(addrs []netip.Addr, target netip.Addr) bool {
	for _, a := range addrs {
		if a.Unmap() == target.Unmap() {
			return true
		}
	}
	return false
}

func waitUntilForCount(t *testing.T, counter *atomic.Int32, want int32, label string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if counter.Load() == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected %s=%d, got %d", label, want, counter.Load())
}

func TestVlessDialContextTransparentHandshakeFailover(t *testing.T) {
	ipA := netip.MustParseAddr("203.0.113.11")
	ipB := netip.MustParseAddr("203.0.113.12")
	const host = "vless-failover.example.test"
	const port = 443
	const portStr = "443"

	brokenAddr, brokenHandshakes := startOutboundBrokenRSTServer(t)
	healthyAddr, healthyHandshakes := startHealthyVlessTLSServer(t, newOutboundSelfSignedTLSConfig(t, host))

	base := newVlessFakeBaseResolver(map[string][]netip.Addr{
		host: {ipA, ipB},
	})
	pool := resolver.NewProxyPoolResolver(base, newOutboundTestPoolConfig())
	t.Cleanup(pool.Close)

	netDialer := newOutboundRoutingNetDialer(map[netip.Addr]outboundRouteTarget{
		ipA: {addr: brokenAddr, delay: 0},
		ipB: {addr: healthyAddr, delay: 45 * time.Millisecond},
	})
	probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
	}
	apiDialer := &countingAPIDialer{
		inner: dialer.NewDialer(
			dialer.WithResolver(pool),
			dialer.WithNetDialer(netDialer),
		),
	}

	v, err := NewVless(VlessOption{
		BasicOption: BasicOption{
			DialerForAPI: apiDialer,
		},
		Name:           "vless-test",
		Server:         host,
		Port:           port,
		UUID:           "b831381d-6324-4d53-ad4f-8cda48b30811",
		TLS:            true,
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatalf("NewVless failed: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	meta := &C.Metadata{
		NetWork: C.TCP,
		Host:    "target.example.com",
		DstPort: 80,
	}

	// Single DialContext call must transparently retry from broken IP A to healthy IP B.
	conn, err := v.DialContext(ctx, meta)
	if err != nil {
		t.Fatalf("expected transparent failover on single DialContext, got error: %v", err)
	}
	defer conn.Close()

	if got := apiDialer.dials.Load(); got != 2 {
		t.Fatalf("expected exactly 2 dial attempts (1 broken + 1 retry), got %d", got)
	}
	if first := apiDialer.connAt(0); first == nil || first.closed.Load() == 0 {
		t.Fatalf("expected failed first rawConn to be closed before retrying")
	}
	if brokenHandshakes.Load() != 1 {
		t.Fatalf("expected 1 handshake attempt on broken IP A, got %d", brokenHandshakes.Load())
	}

	// Verify real VLESS payload round-trip through the transparently failed-over C.Conn.
	payload := []byte("hello-vless-failover")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write over vless conn: %v", err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read over vless conn: %v", err)
	}
	if string(reply) != string(payload) {
		t.Fatalf("unexpected echo payload: got %q, want %q", reply, payload)
	}
	if healthyHandshakes.Load() != 1 {
		t.Fatalf("expected 1 handshake attempt on healthy IP B, got %d", healthyHandshakes.Load())
	}

	// IP A must now be in cooldown.
	primary, backup := pool.SelectCandidateWaves("tcp", host, portStr, "", []netip.Addr{ipA, ipB}, probeFn)
	if containsPoolAddr(primary, ipA) || containsPoolAddr(backup, ipA) {
		t.Fatalf("expected IP A to be cooled down, got primary=%v backup=%v", primary, backup)
	}

	// Second DialContext call goes straight to healthy IP B on the first try (1 dial call).
	conn2, err := v.DialContext(ctx, meta)
	if err != nil {
		t.Fatalf("second DialContext failed: %v", err)
	}
	defer conn2.Close()

	if got := apiDialer.dials.Load(); got != 3 {
		t.Fatalf("expected second DialContext to succeed in 1 dial (total 3), got %d", got)
	}
	waitUntilForCount(t, healthyHandshakes, 2, "healthy IP B handshakes")
	if brokenHandshakes.Load() != 1 {
		t.Fatalf("expected broken IP A not to be hit on second DialContext, got %d", brokenHandshakes.Load())
	}
}

func TestVlessListenPacketContextTransparentHandshakeFailover(t *testing.T) {
	ipA := netip.MustParseAddr("203.0.113.13")
	ipB := netip.MustParseAddr("203.0.113.14")
	const host = "vless-udp-failover.example.test"
	const port = 443
	const portStr = "443"

	brokenAddr, brokenHandshakes := startOutboundBrokenRSTServer(t)
	healthyAddr, healthyHandshakes := startHealthyVlessTLSServer(t, newOutboundSelfSignedTLSConfig(t, host))

	base := newVlessFakeBaseResolver(map[string][]netip.Addr{
		host: {ipA, ipB},
	})
	pool := resolver.NewProxyPoolResolver(base, newOutboundTestPoolConfig())
	t.Cleanup(pool.Close)

	netDialer := newOutboundRoutingNetDialer(map[netip.Addr]outboundRouteTarget{
		ipA: {addr: brokenAddr, delay: 0},
		ipB: {addr: healthyAddr, delay: 45 * time.Millisecond},
	})
	probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
	}
	apiDialer := &countingAPIDialer{
		inner: dialer.NewDialer(
			dialer.WithResolver(pool),
			dialer.WithNetDialer(netDialer),
		),
	}

	v, err := NewVless(VlessOption{
		BasicOption: BasicOption{
			DialerForAPI: apiDialer,
		},
		Name:           "vless-udp-test",
		Server:         host,
		Port:           port,
		UUID:           "b831381d-6324-4d53-ad4f-8cda48b30811",
		UDP:            true,
		TLS:            true,
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatalf("NewVless failed: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	meta := &C.Metadata{
		NetWork: C.UDP,
		DstIP:   netip.MustParseAddr("1.1.1.1"),
		DstPort: 53,
	}

	pc, err := v.ListenPacketContext(ctx, meta)
	if err != nil {
		t.Fatalf("expected ListenPacketContext transparent failover, got error: %v", err)
	}
	defer pc.Close()

	if got := apiDialer.dials.Load(); got != 2 {
		t.Fatalf("expected 2 dial attempts for ListenPacketContext failover, got %d", got)
	}
	if first := apiDialer.connAt(0); first == nil || first.closed.Load() == 0 {
		t.Fatalf("expected failed first rawConn to be closed")
	}
	if brokenHandshakes.Load() != 1 {
		t.Fatalf("expected 1 broken handshake, got %d", brokenHandshakes.Load())
	}
	waitUntilForCount(t, healthyHandshakes, 1, "healthy IP B handshakes")
	primary, backup := pool.SelectCandidateWaves("tcp", host, portStr, "", []netip.Addr{ipA, ipB}, probeFn)
	if containsPoolAddr(primary, ipA) || containsPoolAddr(backup, ipA) {
		t.Fatalf("expected IP A cooled down after UDP failover, got primary=%v backup=%v", primary, backup)
	}
}

func TestVlessDialContextNoRetryOnContextCanceled(t *testing.T) {
	ipA := netip.MustParseAddr("203.0.113.15")
	ipB := netip.MustParseAddr("203.0.113.16")
	const host = "vless-cancel.example.test"
	const port = 443
	const portStr = "443"

	stalledAddr, clientHelloCh, _ := startOutboundStalledServer(t)
	healthyAddr, healthyHandshakes := startHealthyVlessTLSServer(t, newOutboundSelfSignedTLSConfig(t, host))

	base := newVlessFakeBaseResolver(map[string][]netip.Addr{
		host: {ipA, ipB},
	})
	pool := resolver.NewProxyPoolResolver(base, newOutboundTestPoolConfig())
	t.Cleanup(pool.Close)

	netDialer := newOutboundRoutingNetDialer(map[netip.Addr]outboundRouteTarget{
		ipA: {addr: stalledAddr, delay: 0},
		ipB: {addr: healthyAddr, delay: 45 * time.Millisecond},
	})
	probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
	}
	apiDialer := &countingAPIDialer{
		inner: dialer.NewDialer(
			dialer.WithResolver(pool),
			dialer.WithNetDialer(netDialer),
		),
	}

	v, err := NewVless(VlessOption{
		BasicOption: BasicOption{
			DialerForAPI: apiDialer,
		},
		Name:           "vless-cancel-test",
		Server:         host,
		Port:           port,
		UUID:           "b831381d-6324-4d53-ad4f-8cda48b30811",
		TLS:            true,
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatalf("NewVless failed: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	meta := &C.Metadata{
		NetWork: C.TCP,
		Host:    "target.example.com",
		DstPort: 443,
	}

	errCh := make(chan error, 1)
	go func() {
		c, dialErr := v.DialContext(ctx, meta)
		if c != nil {
			_ = c.Close()
		}
		errCh <- dialErr
	}()

	select {
	case <-clientHelloCh:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("timed out waiting for ClientHello on stalled IP A")
	}
	cancel()

	select {
	case err = <-errCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DialContext after cancel")
	}
	if err == nil {
		t.Fatalf("expected DialContext error after ctx cancel")
	}
	if got := apiDialer.dials.Load(); got != 1 {
		t.Fatalf("expected NO retry on context.Canceled (1 dial), got %d", got)
	}
	if healthyHandshakes.Load() != 0 {
		t.Fatalf("expected healthy IP B not to be tried, got %d handshakes", healthyHandshakes.Load())
	}
	if first := apiDialer.connAt(0); first == nil || first.closed.Load() == 0 {
		t.Fatalf("expected rawConn to be closed on canceled DialContext")
	}

	primary, _ := pool.SelectCandidateWaves("tcp", host, portStr, "", []netip.Addr{ipA, ipB}, probeFn)
	if !containsPoolAddr(primary, ipA) {
		t.Fatalf("expected IP A NOT penalized on caller cancel, got primary=%v", primary)
	}
}

func TestVlessDialContextNoRetryAfterTLSSucceeds(t *testing.T) {
	ipA := netip.MustParseAddr("203.0.113.17")
	ipB := netip.MustParseAddr("203.0.113.18")
	const host = "vless-ws-post-tls.example.test"
	const port = 443
	const portStr = "443"

	tlsCfg := newOutboundSelfSignedTLSConfig(t, host)
	badWSAddr, badWSHandshakes := startTLSBadGatewayWSServer(t, tlsCfg)
	healthyAddr, healthyHandshakes := startHealthyVlessTLSServer(t, tlsCfg)

	base := newVlessFakeBaseResolver(map[string][]netip.Addr{
		host: {ipA, ipB},
	})
	pool := resolver.NewProxyPoolResolver(base, newOutboundTestPoolConfig())
	t.Cleanup(pool.Close)

	netDialer := newOutboundRoutingNetDialer(map[netip.Addr]outboundRouteTarget{
		ipA: {addr: badWSAddr, delay: 0},
		ipB: {addr: healthyAddr, delay: 45 * time.Millisecond},
	})
	probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
	}
	apiDialer := &countingAPIDialer{
		inner: dialer.NewDialer(
			dialer.WithResolver(pool),
			dialer.WithNetDialer(netDialer),
		),
	}

	v, err := NewVless(VlessOption{
		BasicOption: BasicOption{
			DialerForAPI: apiDialer,
		},
		Name:           "vless-ws-test",
		Server:         host,
		Port:           port,
		UUID:           "b831381d-6324-4d53-ad4f-8cda48b30811",
		Network:        "ws",
		WSOpts:         WSOptions{Path: "/vless"},
		TLS:            true,
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatalf("NewVless failed: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	meta := &C.Metadata{
		NetWork: C.TCP,
		Host:    "target.example.com",
		DstPort: 443,
	}

	_, err = v.DialContext(ctx, meta)
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected post-TLS 502 error, got %v", err)
	}
	if got := apiDialer.dials.Load(); got != 1 {
		t.Fatalf("expected NO retry when error happens after TLS succeeded (1 dial), got %d", got)
	}
	if badWSHandshakes.Load() != 1 || healthyHandshakes.Load() != 0 {
		t.Fatalf("unexpected handshakes: badWS=%d healthy=%d", badWSHandshakes.Load(), healthyHandshakes.Load())
	}
	if first := apiDialer.connAt(0); first == nil || first.closed.Load() == 0 {
		t.Fatalf("expected failed rawConn to be closed")
	}

	primary, _ := pool.SelectCandidateWaves("tcp", host, portStr, "", []netip.Addr{ipA, ipB}, probeFn)
	if !containsPoolAddr(primary, ipA) {
		t.Fatalf("expected IP A NOT penalized when TLS succeeded and WS HTTP status failed, got primary=%v", primary)
	}
}

func TestVlessDialContextRetriesAtMostOnce(t *testing.T) {
	ipA := netip.MustParseAddr("203.0.113.19")
	ipB := netip.MustParseAddr("203.0.113.20")
	ipC := netip.MustParseAddr("203.0.113.21")
	const host = "vless-max-once.example.test"
	const port = 443

	brokenAddrA, brokenA := startOutboundBrokenRSTServer(t)
	brokenAddrB, brokenB := startOutboundBrokenRSTServer(t)
	healthyAddrC, healthyC := startHealthyVlessTLSServer(t, newOutboundSelfSignedTLSConfig(t, host))

	base := newVlessFakeBaseResolver(map[string][]netip.Addr{
		host: {ipA, ipB, ipC},
	})
	pool := resolver.NewProxyPoolResolver(base, newOutboundTestPoolConfig())
	t.Cleanup(pool.Close)

	netDialer := newOutboundRoutingNetDialer(map[netip.Addr]outboundRouteTarget{
		ipA: {addr: brokenAddrA, delay: 0},
		ipB: {addr: brokenAddrB, delay: 35 * time.Millisecond},
		ipC: {addr: healthyAddrC, delay: 80 * time.Millisecond},
	})
	apiDialer := &countingAPIDialer{
		inner: dialer.NewDialer(
			dialer.WithResolver(pool),
			dialer.WithNetDialer(netDialer),
		),
	}

	v, err := NewVless(VlessOption{
		BasicOption: BasicOption{
			DialerForAPI: apiDialer,
		},
		Name:           "vless-max-once-test",
		Server:         host,
		Port:           port,
		UUID:           "b831381d-6324-4d53-ad4f-8cda48b30811",
		TLS:            true,
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatalf("NewVless failed: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	meta := &C.Metadata{
		NetWork: C.TCP,
		Host:    "target.example.com",
		DstPort: 443,
	}

	// Attempt 0 fails on IP A, single retry fails on IP B -> must stop after 2 attempts.
	if c, err := v.DialContext(ctx, meta); err == nil {
		_ = c.Close()
		t.Fatalf("expected DialContext to fail when first 2 IPs fail TLS handshake")
	}
	if got := apiDialer.dials.Load(); got != 2 {
		t.Fatalf("expected exactly 2 dial attempts (at most 1 retry), got %d", got)
	}
	if brokenA.Load() != 1 || brokenB.Load() != 1 || healthyC.Load() != 0 {
		t.Fatalf("unexpected handshakes: A=%d B=%d C=%d", brokenA.Load(), brokenB.Load(), healthyC.Load())
	}
	for i := 0; i < 2; i++ {
		if c := apiDialer.connAt(i); c == nil || c.closed.Load() == 0 {
			t.Fatalf("expected failed rawConn[%d] to be closed", i)
		}
	}

	// Next call skips cooled-down IP A and IP B and succeeds immediately on IP C.
	conn, err := v.DialContext(ctx, meta)
	if err != nil {
		t.Fatalf("expected next DialContext to succeed on IP C, got %v", err)
	}
	defer conn.Close()

	const msg = "ok-ip-c"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write over IP C conn: %v", err)
	}
	gotMsg := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, gotMsg); err != nil {
		t.Fatalf("read over IP C conn: %v", err)
	}
	if string(gotMsg) != msg {
		t.Fatalf("unexpected echo from IP C: got %q, want %q", gotMsg, msg)
	}
	waitUntilForCount(t, healthyC, 1, "healthy IP C handshakes")
}

func TestHttpAndSocks5TLSHandshakeFailureCoolsDownIP(t *testing.T) {
	t.Run("http_tls", func(t *testing.T) {
		ipA := netip.MustParseAddr("203.0.113.22")
		ipB := netip.MustParseAddr("203.0.113.23")
		const host = "http-tls.example.test"
		const port = 443
		const portStr = "443"

		brokenAddr, brokenCount := startOutboundBrokenRSTServer(t)
		healthyAddr, healthyCount := startHealthyHTTPConnectTLSServer(t, newOutboundSelfSignedTLSConfig(t, host))

		base := newVlessFakeBaseResolver(map[string][]netip.Addr{host: {ipA, ipB}})
		pool := resolver.NewProxyPoolResolver(base, newOutboundTestPoolConfig())
		t.Cleanup(pool.Close)

		netDialer := newOutboundRoutingNetDialer(map[netip.Addr]outboundRouteTarget{
			ipA: {addr: brokenAddr, delay: 0},
			ipB: {addr: healthyAddr, delay: 45 * time.Millisecond},
		})
		probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
			return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
		}

		h, err := NewHttp(HttpOption{
			BasicOption: BasicOption{
				DialerForAPI: dialer.NewDialer(
					dialer.WithResolver(pool),
					dialer.WithNetDialer(netDialer),
				),
			},
			Name:           "http-tls-test",
			Server:         host,
			Port:           port,
			TLS:            true,
			SkipCertVerify: true,
		})
		if err != nil {
			t.Fatalf("NewHttp failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		meta := &C.Metadata{NetWork: C.TCP, Host: "example.com", DstPort: 80}

		if c, err := h.DialContext(ctx, meta); err == nil {
			_ = c.Close()
			t.Fatalf("expected first HTTP TLS DialContext on IP A to fail")
		}
		if brokenCount.Load() != 1 {
			t.Fatalf("expected IP A to receive handshake, got %d", brokenCount.Load())
		}
		primary, backup := pool.SelectCandidateWaves("tcp", host, portStr, "", []netip.Addr{ipA, ipB}, probeFn)
		if containsPoolAddr(primary, ipA) || containsPoolAddr(backup, ipA) {
			t.Fatalf("expected IP A cooled down after HTTP TLS failure, got primary=%v backup=%v", primary, backup)
		}

		c2, err := h.DialContext(ctx, meta)
		if err != nil {
			t.Fatalf("expected second HTTP TLS DialContext on IP B to succeed, got %v", err)
		}
		defer c2.Close()
		if healthyCount.Load() != 1 {
			t.Fatalf("expected healthy IP B to complete HTTP TLS handshake")
		}
	})

	t.Run("socks5_tls_dial_and_udp", func(t *testing.T) {
		ipA := netip.MustParseAddr("203.0.113.24")
		ipB := netip.MustParseAddr("203.0.113.25")
		const host = "socks5-tls.example.test"
		const port = 1080
		const portStr = "1080"

		brokenAddr, brokenCount := startOutboundBrokenRSTServer(t)
		healthyAddr, healthyCount := startHealthySocks5TLSServer(t, newOutboundSelfSignedTLSConfig(t, host))

		base := newVlessFakeBaseResolver(map[string][]netip.Addr{host: {ipA, ipB}})
		pool := resolver.NewProxyPoolResolver(base, newOutboundTestPoolConfig())
		t.Cleanup(pool.Close)

		netDialer := newOutboundRoutingNetDialer(map[netip.Addr]outboundRouteTarget{
			ipA: {addr: brokenAddr, delay: 0},
			ipB: {addr: healthyAddr, delay: 45 * time.Millisecond},
		})
		probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
			return netDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
		}

		ss, err := NewSocks5(Socks5Option{
			BasicOption: BasicOption{
				DialerForAPI: dialer.NewDialer(
					dialer.WithResolver(pool),
					dialer.WithNetDialer(netDialer),
				),
			},
			Name:           "socks5-tls-test",
			Server:         host,
			Port:           port,
			TLS:            true,
			UDP:            true,
			SkipCertVerify: true,
		})
		if err != nil {
			t.Fatalf("NewSocks5 failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		tcpMeta := &C.Metadata{NetWork: C.TCP, Host: "example.com", DstPort: 80}

		// DialContext failure cools down IP A.
		if c, err := ss.DialContext(ctx, tcpMeta); err == nil {
			_ = c.Close()
			t.Fatalf("expected first SOCKS5 TLS DialContext on IP A to fail")
		}
		if brokenCount.Load() != 1 {
			t.Fatalf("expected IP A to receive handshake, got %d", brokenCount.Load())
		}
		primary, backup := pool.SelectCandidateWaves("tcp", host, portStr, "", []netip.Addr{ipA, ipB}, probeFn)
		if containsPoolAddr(primary, ipA) || containsPoolAddr(backup, ipA) {
			t.Fatalf("expected IP A cooled down after SOCKS5 TLS failure, got primary=%v backup=%v", primary, backup)
		}

		c2, err := ss.DialContext(ctx, tcpMeta)
		if err != nil {
			t.Fatalf("expected second SOCKS5 TLS DialContext on IP B to succeed, got %v", err)
		}
		defer c2.Close()
		if healthyCount.Load() != 1 {
			t.Fatalf("expected healthy IP B to complete SOCKS5 TLS handshake")
		}

		// Also verify ListenPacketContext TLS failure cools down a broken IP.
		ipC := netip.MustParseAddr("203.0.113.26")
		ipD := netip.MustParseAddr("203.0.113.27")
		const udpHost = "socks5-udp-tls.example.test"
		base2 := newVlessFakeBaseResolver(map[string][]netip.Addr{udpHost: {ipC, ipD}})
		pool2 := resolver.NewProxyPoolResolver(base2, newOutboundTestPoolConfig())
		t.Cleanup(pool2.Close)

		brokenAddr2, brokenCount2 := startOutboundBrokenRSTServer(t)
		healthyAddr2, _ := startHealthySocks5TLSServer(t, newOutboundSelfSignedTLSConfig(t, udpHost))
		netDialer2 := newOutboundRoutingNetDialer(map[netip.Addr]outboundRouteTarget{
			ipC: {addr: brokenAddr2, delay: 0},
			ipD: {addr: healthyAddr2, delay: 45 * time.Millisecond},
		})
		probeFn2 := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
			return netDialer2.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
		}
		ss2, err := NewSocks5(Socks5Option{
			BasicOption: BasicOption{
				DialerForAPI: dialer.NewDialer(
					dialer.WithResolver(pool2),
					dialer.WithNetDialer(netDialer2),
				),
			},
			Name:           "socks5-udp-tls-test",
			Server:         udpHost,
			Port:           port,
			TLS:            true,
			UDP:            true,
			SkipCertVerify: true,
		})
		if err != nil {
			t.Fatalf("NewSocks5 (udp) failed: %v", err)
		}

		udpMeta := &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("1.1.1.1"), DstPort: 53}
		if pc, err := ss2.ListenPacketContext(ctx, udpMeta); err == nil {
			_ = pc.Close()
			t.Fatalf("expected SOCKS5 ListenPacketContext TLS handshake on IP C to fail")
		}
		if brokenCount2.Load() != 1 {
			t.Fatalf("expected IP C to receive handshake in ListenPacketContext, got %d", brokenCount2.Load())
		}
		primary2, backup2 := pool2.SelectCandidateWaves("tcp", udpHost, portStr, "", []netip.Addr{ipC, ipD}, probeFn2)
		if containsPoolAddr(primary2, ipC) || containsPoolAddr(backup2, ipC) {
			t.Fatalf("expected IP C cooled down after SOCKS5 ListenPacketContext TLS failure, got primary=%v backup=%v", primary2, backup2)
		}
	})
}
