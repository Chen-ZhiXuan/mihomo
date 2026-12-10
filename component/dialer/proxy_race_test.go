package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/miekg/dns"
)

type fakeProxyBaseResolver struct {
	mu            sync.Mutex
	ips           map[string][]netip.Addr
	lookupFn      func(host string) ([]netip.Addr, error)
	uncachedFn    func(host string) ([]netip.Addr, error)
	lookupCalls   atomic.Int32
	uncachedCalls atomic.Int32
}

func newFakeResolver(hostIPs map[string][]netip.Addr) *fakeProxyBaseResolver {
	copied := make(map[string][]netip.Addr, len(hostIPs))
	for k, v := range hostIPs {
		cp := make([]netip.Addr, len(v))
		copy(cp, v)
		copied[k] = cp
	}
	return &fakeProxyBaseResolver{ips: copied}
}

func (f *fakeProxyBaseResolver) resolve(host string, uncached bool) ([]netip.Addr, error) {
	if uncached {
		f.uncachedCalls.Add(1)
	} else {
		f.lookupCalls.Add(1)
	}

	f.mu.Lock()
	lFn := f.lookupFn
	uFn := f.uncachedFn
	staticIPs := f.ips[host]
	f.mu.Unlock()

	if uncached && uFn != nil {
		return uFn(host)
	}
	if !uncached && lFn != nil {
		return lFn(host)
	}
	if len(staticIPs) == 0 {
		return nil, resolver.ErrIPNotFound
	}
	out := make([]netip.Addr, len(staticIPs))
	copy(out, staticIPs)
	return out, nil
}

func filterFamily(ips []netip.Addr, wantV4 bool) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if wantV4 && ip.Is4() {
			out = append(out, ip)
		} else if !wantV4 && ip.Is6() {
			out = append(out, ip)
		}
	}
	if len(out) == 0 {
		return nil, resolver.ErrIPNotFound
	}
	return out, nil
}

func (f *fakeProxyBaseResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.resolve(host, false)
}

func (f *fakeProxyBaseResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := f.resolve(host, false)
	if err != nil {
		return nil, err
	}
	return filterFamily(ips, true)
}

func (f *fakeProxyBaseResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := f.resolve(host, false)
	if err != nil {
		return nil, err
	}
	return filterFamily(ips, false)
}

func (f *fakeProxyBaseResolver) LookupIPUncached(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.resolve(host, true)
}

func (f *fakeProxyBaseResolver) LookupIPv4Uncached(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := f.resolve(host, true)
	if err != nil {
		return nil, err
	}
	return filterFamily(ips, true)
}

func (f *fakeProxyBaseResolver) LookupIPv6Uncached(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := f.resolve(host, true)
	if err != nil {
		return nil, err
	}
	return filterFamily(ips, false)
}

func (f *fakeProxyBaseResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	return nil, nil
}

func (f *fakeProxyBaseResolver) ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	return nil, errors.New("not implemented")
}

// Invalid returns true when the resolver is active/valid in Mihomo semantics.
func (f *fakeProxyBaseResolver) Invalid() bool { return true }
func (f *fakeProxyBaseResolver) ClearCache()   {}
func (f *fakeProxyBaseResolver) ResetConnection() {
}

var (
	_ resolver.Resolver         = (*fakeProxyBaseResolver)(nil)
	_ resolver.UncachedResolver = (*fakeProxyBaseResolver)(nil)
)

type trackingConn struct {
	net.Conn
	tag    string
	closed atomic.Int32
}

func (c *trackingConn) Close() error {
	c.closed.Add(1)
	return c.Conn.Close()
}

func unwrapTrackingConn(t *testing.T, conn net.Conn) *trackingConn {
	t.Helper()
	tc, ok := N.FindUpstream[*trackingConn](conn, nil)
	if !ok || tc == nil {
		t.Fatalf("expected *trackingConn in upstream chain, got %#v", conn)
	}
	return tc
}

type outerUpstreamConn struct {
	net.Conn
}

func (c *outerUpstreamConn) Upstream() any {
	return c.Conn
}

type outerNetConnWrapper struct {
	net.Conn
}

func (c *outerNetConnWrapper) NetConn() net.Conn {
	return c.Conn
}

func startLocalTCPServer(t *testing.T) (addr string, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 32)
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	_, p, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("failed to split listener addr: %v", err)
	}
	return ln.Addr().String(), p
}

func saveGlobals(t *testing.T) {
	t.Helper()
	origProxy := resolver.ProxyServerHostResolver
	origSys := resolver.SystemResolver
	origDisableIPv6 := resolver.DisableIPv6
	origTCPConcurrent := GetTcpConcurrent()

	SetTcpConcurrent(false)
	resolver.DisableIPv6 = true

	t.Cleanup(func() {
		resolver.ProxyServerHostResolver = origProxy
		resolver.SystemResolver = origSys
		resolver.DisableIPv6 = origDisableIPv6
		SetTcpConcurrent(origTCPConcurrent)
		resolver.SetProxyProbeDialer(proxyProbeDial)
	})
}

func testPoolConfig() resolver.ProxyIPPoolConfig {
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

func dialRealListener(ctx context.Context, listenerAddr, tag string) (net.Conn, error) {
	d := &net.Dialer{}
	c, err := d.DialContext(ctx, "tcp", listenerAddr)
	if err != nil {
		return nil, err
	}
	return &trackingConn{Conn: c, tag: tag}, nil
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal(msg)
}

func TestInitRegistersTUNSafeProbeDialer(t *testing.T) {
	saveGlobals(t)
	_, port := startLocalTCPServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := proxyProbeDial(ctx, "tcp", netip.MustParseAddr("127.0.0.1"), port)
	if err != nil {
		t.Fatalf("proxyProbeDial failed: %v", err)
	}
	_ = conn.Close()
}

func TestProxyRaceSimultaneousPicksFastAndCancelsBlackholeNoFDLeak(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	blackholeIP := netip.MustParseAddr("198.51.100.1")
	slowIP := netip.MustParseAddr("198.51.100.2")
	fastIP := netip.MustParseAddr("198.51.100.3")

	base := newFakeResolver(map[string][]netip.Addr{
		"proxy.race.test": {blackholeIP, slowIP, fastIP},
	})
	pool := resolver.NewProxyPoolResolver(base, testPoolConfig())
	defer pool.Close()

	// Confirm racing works even when global tcp-concurrent is false.
	SetTcpConcurrent(false)

	var blackholeCanceled atomic.Bool
	var slowCanceled atomic.Bool

	customDialer := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		switch host {
		case blackholeIP.String():
			<-ctx.Done()
			blackholeCanceled.Store(true)
			return nil, ctx.Err()
		case slowIP.String():
			select {
			case <-time.After(300 * time.Millisecond):
				return dialRealListener(ctx, listenerAddr, host)
			case <-ctx.Done():
				slowCanceled.Store(true)
				return nil, ctx.Err()
			}
		case fastIP.String():
			return dialRealListener(ctx, listenerAddr, host)
		default:
			return nil, errors.New("unexpected ip: " + host)
		}
	})

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := DialContext(ctx, "tcp", net.JoinHostPort("proxy.race.test", port),
		WithResolver(pool),
		WithNetDialer(customDialer),
	)
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("simultaneous race took too long (%v), expected fast IP to win promptly", elapsed)
	}

	if tc := unwrapTrackingConn(t, conn); tc.tag != fastIP.String() {
		t.Fatalf("expected winner %s, got %s", fastIP, tc.tag)
	}

	waitUntil(t, 500*time.Millisecond, func() bool {
		return blackholeCanceled.Load() && slowCanceled.Load()
	}, "expected losing blackhole and slow dials to be canceled promptly")
}

func TestProxyRaceConcurrentWinnersCloseExtraConn(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	ip1 := netip.MustParseAddr("198.51.100.11")
	ip2 := netip.MustParseAddr("198.51.100.12")
	ip3 := netip.MustParseAddr("198.51.100.13")

	base := newFakeResolver(map[string][]netip.Addr{
		"proxy.concurrent.test": {ip1, ip2, ip3},
	})
	pool := resolver.NewProxyPoolResolver(base, testPoolConfig())
	defer pool.Close()

	// Synchronize all 3 racers so every single one opens a real TCP socket at
	// nearly the exact same instant; 1 wins and the other 2 MUST be closed!
	ready := make(chan struct{})
	var arrived atomic.Int32
	var mu sync.Mutex
	var created []*trackingConn

	customDialer := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		// Open real connection using a background dial so all 3 succeed even if
		// cancel() races with dial completion.
		bgCtx, bgCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer bgCancel()
		c, err := dialRealListener(bgCtx, listenerAddr, host)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		created = append(created, c.(*trackingConn))
		mu.Unlock()
		if arrived.Add(1) == 3 {
			close(ready)
		}
		select {
		case <-ready:
		case <-time.After(500 * time.Millisecond):
		}
		return c, nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Direct call to raceIPs avoids background probe invoking customDialer.
	winner, ok, errs := raceIPs(ctx, pool, "tcp", "proxy.concurrent.test", "", []netip.Addr{ip1, ip2, ip3}, port, option{netDialer: customDialer}, 0)
	if !ok || winner == nil {
		t.Fatalf("expected winner, got ok=%v errs=%v", ok, errs)
	}
	defer winner.Close()

	winnerTC := unwrapTrackingConn(t, winner)

	waitUntil(t, time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		if len(created) != 3 {
			return false
		}
		closedOthers := 0
		for _, c := range created {
			if c == winnerTC {
				continue
			}
			if c.closed.Load() > 0 {
				closedOthers++
			}
		}
		return closedOthers == 2
	}, "expected both extra concurrent winner connections to be closed (zero fd leak)")

	if winnerTC.closed.Load() != 0 {
		t.Fatalf("winning connection was unexpectedly closed")
	}
}

func TestProxyRaceWinningDoesNotPenalizeCancelledSiblings(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	slowIP := netip.MustParseAddr("198.51.100.21")
	fastIP := netip.MustParseAddr("198.51.100.22")

	base := newFakeResolver(map[string][]netip.Addr{
		"proxy.nopenalty.test": {slowIP, fastIP},
	})
	cfg := testPoolConfig()
	cfg.MinPoolSize = 1
	pool := resolver.NewProxyPoolResolver(base, cfg)
	defer pool.Close()

	// Use no-op probe dialer that succeeds so background probing does not fail slowIP.
	resolver.SetProxyProbeDialer(func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return dialRealListener(ctx, listenerAddr, ip.String())
	})

	var slowCanceled atomic.Bool
	dialerFn := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		if host == slowIP.String() {
			<-ctx.Done()
			slowCanceled.Store(true)
			return nil, ctx.Err()
		}
		return dialRealListener(ctx, listenerAddr, host)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Use raceIPs directly so probeFn doesn't run dialerFn on slowIP.
	pool.SelectCandidates("tcp", "proxy.nopenalty.test", port, "", []netip.Addr{slowIP, fastIP}, nil)
	conn, ok, errs := raceIPs(ctx, pool, "tcp", "proxy.nopenalty.test", "", []netip.Addr{slowIP, fastIP}, port, option{netDialer: dialerFn}, 0)
	if !ok || conn == nil {
		t.Fatalf("raceIPs failed: %v", errs)
	}
	_ = conn.Close()

	waitUntil(t, 500*time.Millisecond, slowCanceled.Load, "expected slowIP dial to be canceled")
	time.Sleep(20 * time.Millisecond)

	// Cancelled slowIP must NOT be placed into cooldown!
	candidates := pool.SelectCandidates("tcp", "proxy.nopenalty.test", port, "", []netip.Addr{slowIP, fastIP}, nil)
	foundSlow := false
	foundFast := false
	for _, ip := range candidates {
		if ip == slowIP {
			foundSlow = true
		}
		if ip == fastIP {
			foundFast = true
		}
	}
	if !foundSlow || !foundFast {
		t.Fatalf("expected both fastIP and non-penalized slowIP in candidates, got %v", candidates)
	}
}

func TestProxyRaceFailureRecordsCircuitBreakerAndSkipsBadIP(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	badIP := netip.MustParseAddr("198.51.100.31")
	goodIP := netip.MustParseAddr("198.51.100.32")

	base := newFakeResolver(map[string][]netip.Addr{
		"proxy.cb.test": {badIP, goodIP},
	})
	cfg := testPoolConfig()
	cfg.BaseCooldown = 30 * time.Second
	cfg.MaxCooldown = 60 * time.Second
	pool := resolver.NewProxyPoolResolver(base, cfg)
	defer pool.Close()

	var dial1GoodCalls atomic.Int32
	dial1 := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		if host == badIP.String() {
			return nil, errors.New("connection refused")
		}
		// Give badIP time to fail before goodIP wins so passive failure is recorded.
		time.Sleep(25 * time.Millisecond)
		c, err := dialRealListener(ctx, listenerAddr, host)
		if err == nil {
			dial1GoodCalls.Add(1)
		}
		return c, err
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn1, err := DialContext(ctx, "tcp", net.JoinHostPort("proxy.cb.test", port),
		WithResolver(pool),
		WithNetDialer(dial1),
	)
	if err != nil {
		t.Fatalf("first DialContext failed: %v", err)
	}
	_ = conn1.Close()

	// Wait for the initial background sample & active probe (launched by dial1) to finish
	// so a pending probe cannot later invoke dial2 and trigger false positives on badDialed.
	waitUntil(t, 2*time.Second, func() bool {
		return base.uncachedCalls.Load() >= 1 && dial1GoodCalls.Load() >= 2
	}, "expected initial background sample and probe from dial1 to finish")
	time.Sleep(20 * time.Millisecond)

	// Verify SelectCandidates now skips badIP (only returns goodIP).
	candidates := pool.SelectCandidates("tcp", "proxy.cb.test", port, "", []netip.Addr{badIP, goodIP}, nil)
	if len(candidates) != 1 || candidates[0] != goodIP {
		t.Fatalf("expected circuit breaker to select only [%s], got %v", goodIP, candidates)
	}

	// Second dial must NOT attempt badIP at all.
	var badDialed atomic.Int32
	var goodDialed atomic.Int32
	dial2 := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		if host == badIP.String() {
			badDialed.Add(1)
			return nil, errors.New("connection refused")
		}
		goodDialed.Add(1)
		return dialRealListener(ctx, listenerAddr, host)
	})

	conn2, err := DialContext(ctx, "tcp", net.JoinHostPort("proxy.cb.test", port),
		WithResolver(pool),
		WithNetDialer(dial2),
	)
	if err != nil {
		t.Fatalf("second DialContext failed: %v", err)
	}
	_ = conn2.Close()

	if badDialed.Load() != 0 {
		t.Fatalf("expected badIP to be skipped on second dial, dialed %d times", badDialed.Load())
	}
	if goodDialed.Load() == 0 {
		t.Fatalf("expected goodIP to be dialed on second dial")
	}
}

func TestProxyRaceFallbackWaveWhenPrimaryWaveFails(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	bad1 := netip.MustParseAddr("198.51.100.41")
	bad2 := netip.MustParseAddr("198.51.100.42")
	bad3 := netip.MustParseAddr("198.51.100.43")
	good4 := netip.MustParseAddr("198.51.100.44")

	base := newFakeResolver(map[string][]netip.Addr{
		"proxy.fallback.test": {bad1, bad2, bad3, good4},
	})
	cfg := testPoolConfig()
	cfg.RaceCount = 2
	pool := resolver.NewProxyPoolResolver(base, cfg)
	defer pool.Close()

	dialerFn := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		if host == good4.String() {
			return dialRealListener(ctx, listenerAddr, host)
		}
		return nil, errors.New("connection refused")
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := DialContext(ctx, "tcp", net.JoinHostPort("proxy.fallback.test", port),
		WithResolver(pool),
		WithNetDialer(dialerFn),
	)
	if err != nil {
		t.Fatalf("fallback wave DialContext failed: %v", err)
	}
	defer conn.Close()

	if tc := unwrapTrackingConn(t, conn); tc.tag != good4.String() {
		t.Fatalf("expected fallback winner %s, got %s", good4, tc.tag)
	}
}

func TestProxyRaceStaggeredModePrimaryFastAndFailoverOnStall(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	t.Run("PrimaryFastSkipsSecondary", func(t *testing.T) {
		ip1 := netip.MustParseAddr("198.51.100.51")
		ip2 := netip.MustParseAddr("198.51.100.52")

		base := newFakeResolver(map[string][]netip.Addr{
			"proxy.stagger-fast.test": {ip1, ip2},
		})
		cfg := testPoolConfig()
		cfg.RaceStaggerDelay = 150 * time.Millisecond
		pool := resolver.NewProxyPoolResolver(base, cfg)
		defer pool.Close()

		// Seed fast RTT for ip1 so SelectCandidates definitely puts ip1 first.
		pool.RecordDialSuccess("proxy.stagger-fast.test", port, "", ip1, 5*time.Millisecond)
		pool.RecordDialSuccess("proxy.stagger-fast.test", port, "", ip2, 80*time.Millisecond)

		var ip2Dialed atomic.Int32
		dialerFn := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(address)
			if host == ip2.String() {
				ip2Dialed.Add(1)
			}
			return dialRealListener(ctx, listenerAddr, host)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		conn, ok, errs := raceIPs(ctx, pool, "tcp", "proxy.stagger-fast.test", "", []netip.Addr{ip1, ip2}, port, option{netDialer: dialerFn}, cfg.RaceStaggerDelay)
		if !ok || conn == nil {
			t.Fatalf("staggered dial failed: %v", errs)
		}
		defer conn.Close()

		if tc := unwrapTrackingConn(t, conn); tc.tag != ip1.String() {
			t.Fatalf("expected primary %s, got %s", ip1, tc.tag)
		}
		if ip2Dialed.Load() != 0 {
			t.Fatalf("expected secondary IP not to be dialed when primary succeeds quickly, dialed %d times", ip2Dialed.Load())
		}
	})

	t.Run("PrimaryStallsFailsOverAfterStagger", func(t *testing.T) {
		stallingIP := netip.MustParseAddr("198.51.100.53")
		secondaryIP := netip.MustParseAddr("198.51.100.54")

		base := newFakeResolver(map[string][]netip.Addr{
			"proxy.stagger-stall.test": {stallingIP, secondaryIP},
		})
		cfg := testPoolConfig()
		cfg.RaceStaggerDelay = 60 * time.Millisecond
		pool := resolver.NewProxyPoolResolver(base, cfg)
		defer pool.Close()

		var primaryCanceled atomic.Bool
		dialerFn := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(address)
			if host == stallingIP.String() {
				<-ctx.Done()
				primaryCanceled.Store(true)
				return nil, ctx.Err()
			}
			return dialRealListener(ctx, listenerAddr, host)
		})

		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		conn, ok, errs := raceIPs(ctx, pool, "tcp", "proxy.stagger-stall.test", "", []netip.Addr{stallingIP, secondaryIP}, port, option{netDialer: dialerFn}, cfg.RaceStaggerDelay)
		if !ok || conn == nil {
			t.Fatalf("staggered failover failed: %v", errs)
		}
		defer conn.Close()

		elapsed := time.Since(start)
		if elapsed < 45*time.Millisecond {
			t.Fatalf("secondary launched too early (%v), expected stagger ~60ms", elapsed)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("staggered failover took too long (%v)", elapsed)
		}
		if tc := unwrapTrackingConn(t, conn); tc.tag != secondaryIP.String() {
			t.Fatalf("expected secondary %s to win, got %s", secondaryIP, tc.tag)
		}
		waitUntil(t, 500*time.Millisecond, primaryCanceled.Load, "expected stalling primary to be canceled after secondary won")
	})

	t.Run("PrimaryEarlyErrorLaunchesSecondaryImmediately", func(t *testing.T) {
		refusedIP := netip.MustParseAddr("198.51.100.55")
		secondaryIP := netip.MustParseAddr("198.51.100.56")

		base := newFakeResolver(map[string][]netip.Addr{
			"proxy.stagger-early.test": {refusedIP, secondaryIP},
		})
		cfg := testPoolConfig()
		cfg.RaceStaggerDelay = 500 * time.Millisecond
		pool := resolver.NewProxyPoolResolver(base, cfg)
		defer pool.Close()

		dialerFn := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(address)
			if host == refusedIP.String() {
				return nil, errors.New("connection refused")
			}
			return dialRealListener(ctx, listenerAddr, host)
		})

		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		conn, ok, errs := raceIPs(ctx, pool, "tcp", "proxy.stagger-early.test", "", []netip.Addr{refusedIP, secondaryIP}, port, option{netDialer: dialerFn}, cfg.RaceStaggerDelay)
		if !ok || conn == nil {
			t.Fatalf("early failover failed: %v", errs)
		}
		defer conn.Close()

		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("expected early failover faster than 500ms stagger, took %v", elapsed)
		}
		if tc := unwrapTrackingConn(t, conn); tc.tag != secondaryIP.String() {
			t.Fatalf("expected secondary %s to win, got %s", secondaryIP, tc.tag)
		}
	})
}

func TestProxyRaceDirectResolverAndExplicitNilBypassPool(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	proxyIP := netip.MustParseAddr("198.51.100.61")
	directIP1 := netip.MustParseAddr("198.51.100.62")
	directIP2 := netip.MustParseAddr("198.51.100.63")

	proxyBase := newFakeResolver(map[string][]netip.Addr{
		"direct.site.test": {proxyIP},
	})
	pool := resolver.NewProxyPoolResolver(proxyBase, testPoolConfig())
	defer pool.Close()
	resolver.ProxyServerHostResolver = pool

	// Subtest 1: Explicit non-pool DirectHostResolver bypasses proxy pool and preserves serial dial when tcp-concurrent=false.
	t.Run("NonPoolResolverBypassesPool", func(t *testing.T) {
		directRes := newFakeResolver(map[string][]netip.Addr{
			"direct.site.test": {directIP1, directIP2},
		})

		var ip2Dialed atomic.Int32
		dialerFn := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(address)
			if host == directIP2.String() {
				ip2Dialed.Add(1)
			}
			// Even with a small delay on ip1, upstream serialDialContext must NOT race ip2.
			time.Sleep(30 * time.Millisecond)
			return dialRealListener(ctx, listenerAddr, host)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		conn, err := DialContext(ctx, "tcp", net.JoinHostPort("direct.site.test", port),
			WithResolver(directRes),
			WithNetDialer(dialerFn),
		)
		if err != nil {
			t.Fatalf("direct DialContext failed: %v", err)
		}
		defer conn.Close()

		if tc := conn.(*trackingConn); tc.tag != directIP1.String() {
			t.Fatalf("expected serial dial to connect to %s, got %s", directIP1, tc.tag)
		}
		if ip2Dialed.Load() != 0 {
			t.Fatalf("direct resolver unexpectedly raced ip2 (%d calls)", ip2Dialed.Load())
		}
		if proxyBase.lookupCalls.Load() != 0 {
			t.Fatalf("proxy pool base resolver was unexpectedly queried for direct dial")
		}
	})

	// Subtest 2: Explicit WithResolver(nil) (e.g. Direct outbound when dns.enable: false)
	// must fall back to SystemResolver and NOT hit ProxyServerHostResolver.
	t.Run("ExplicitNilResolverDoesNotHitProxyPool", func(t *testing.T) {
		sysRes := newFakeResolver(map[string][]netip.Addr{
			"direct.sys.test": {directIP1, directIP2},
		})
		resolver.SystemResolver = sysRes

		var ip2Dialed atomic.Int32
		dialerFn := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(address)
			if host == directIP2.String() {
				ip2Dialed.Add(1)
			}
			time.Sleep(25 * time.Millisecond)
			return dialRealListener(ctx, listenerAddr, host)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		conn, err := DialContext(ctx, "tcp", net.JoinHostPort("direct.sys.test", port),
			WithResolver(nil),
			WithNetDialer(dialerFn),
		)
		if err != nil {
			t.Fatalf("direct nil-resolver DialContext failed: %v", err)
		}
		defer conn.Close()

		if tc := conn.(*trackingConn); tc.tag != directIP1.String() {
			t.Fatalf("expected SystemResolver IP %s, got %s", directIP1, tc.tag)
		}
		if sysRes.lookupCalls.Load() == 0 {
			t.Fatalf("expected SystemResolver to be queried")
		}
		if ip2Dialed.Load() != 0 {
			t.Fatalf("expected serial direct dial without proxy racing, ip2 dialed %d times", ip2Dialed.Load())
		}
	})
}

func TestProxyRaceLiteralIPAndDisabledAndUDPBypassPool(t *testing.T) {
	saveGlobals(t)
	_, port := startLocalTCPServer(t)

	base := newFakeResolver(map[string][]netip.Addr{
		"proxy.bypass.test": {netip.MustParseAddr("198.51.100.71"), netip.MustParseAddr("198.51.100.72")},
	})
	pool := resolver.NewProxyPoolResolver(base, testPoolConfig())
	defer pool.Close()

	// Literal IPv4 bypasses pool cleanly and connects directly to local TCP server.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port), WithResolver(pool))
	if err != nil {
		t.Fatalf("literal IP DialContext failed: %v", err)
	}
	_ = conn.Close()

	if base.lookupCalls.Load() != 0 || base.uncachedCalls.Load() != 0 {
		t.Fatalf("expected literal IP to bypass resolver/pool, got lookup=%d uncached=%d", base.lookupCalls.Load(), base.uncachedCalls.Load())
	}

	// matchProxyPool checks: UDP and disabled pool both return false.
	if _, _, ok := matchProxyPool("udp", "proxy.bypass.test:443", pool); ok {
		t.Fatalf("expected UDP network to bypass proxy TCP racing")
	}
	if _, _, ok := matchProxyPool("tcp", "127.0.0.1:443", pool); ok {
		t.Fatalf("expected literal IPv4 to bypass proxy TCP racing")
	}
	if _, _, ok := matchProxyPool("tcp", "[::1]:443", pool); ok {
		t.Fatalf("expected literal IPv6 to bypass proxy TCP racing")
	}

	disabledCfg := testPoolConfig()
	disabledCfg.Enable = false
	disabledPool := resolver.NewProxyPoolResolver(base, disabledCfg)
	defer disabledPool.Close()
	if _, _, ok := matchProxyPool("tcp", "proxy.bypass.test:443", disabledPool); ok {
		t.Fatalf("expected disabled ProxyPoolResolver to bypass racing")
	}
}

func TestProxyRaceSingleIPFailureTriggersRefresh(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	deadIP := netip.MustParseAddr("198.51.100.81")
	freshIP := netip.MustParseAddr("198.51.100.82")

	base := newFakeResolver(map[string][]netip.Addr{
		"proxy.refresh.test": {deadIP},
	})
	// Initial sampling also sees only deadIP so the pool genuinely has 1 IP.
	base.uncachedFn = func(host string) ([]netip.Addr, error) {
		return []netip.Addr{deadIP}, nil
	}

	cfg := testPoolConfig()
	cfg.SampleCount = 2
	cfg.SampleInterval = 15 * time.Millisecond
	cfg.MinPoolSize = 1
	pool := resolver.NewProxyPoolResolver(base, cfg)
	defer pool.Close()

	// Seed pool initially and wait for initial single-IP sampling to settle.
	_, _ = pool.LookupIPv4(context.Background(), "proxy.refresh.test")
	waitUntil(t, time.Second, func() bool {
		return base.uncachedCalls.Load() >= 2
	}, "expected initial sampling to finish")
	time.Sleep(40 * time.Millisecond)

	// Now DNS starts rotating to freshIP; trigger refresh via single-IP dial failure.
	base.mu.Lock()
	base.uncachedFn = func(host string) ([]netip.Addr, error) {
		return []netip.Addr{freshIP}, nil
	}
	base.mu.Unlock()
	beforeUncached := base.uncachedCalls.Load()

	refuseDeadDialer := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		if host == freshIP.String() {
			return dialRealListener(ctx, listenerAddr, host)
		}
		return nil, errors.New("connection refused")
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Dial through full DialContext: pool has only [deadIP] -> len(wave) == 1 failure -> TriggerRefresh.
	_, err := DialContext(ctx, "tcp", net.JoinHostPort("proxy.refresh.test", port),
		WithResolver(pool),
		WithNetDialer(refuseDeadDialer),
	)
	if err == nil {
		t.Fatalf("expected single-IP dial failure")
	}

	waitUntil(t, 2*time.Second, func() bool {
		if base.uncachedCalls.Load() <= beforeUncached {
			return false
		}
		cands := pool.SelectCandidates("tcp", "proxy.refresh.test", port, "", []netip.Addr{deadIP}, nil)
		for _, ip := range cands {
			if ip == freshIP {
				return true
			}
		}
		return false
	}, "expected single-IP failure to trigger background refresh and discover freshIP")
}

func TestProxyRaceDialerProxyRegisteredHostAndPerInterfaceScope(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	badOnEthGoodOnWifi := netip.MustParseAddr("198.51.100.91")
	alwaysGoodIP := netip.MustParseAddr("198.51.100.92")
	directWebIP1 := netip.MustParseAddr("198.51.100.93")
	directWebIP2 := netip.MustParseAddr("198.51.100.94")

	proxyBase := newFakeResolver(map[string][]netip.Addr{
		"node.airport.test": {badOnEthGoodOnWifi, alwaysGoodIP},
	})
	cfg := testPoolConfig()
	cfg.BaseCooldown = 30 * time.Second
	pool := resolver.NewProxyPoolResolver(proxyBase, cfg)
	defer pool.Close()
	pool.RegisterProxyHosts([]string{"node.airport.test"})
	resolver.ProxyServerHostResolver = pool

	// Simulate DirectHostResolver (used by Direct.DialContext when proxy uses dialer-proxy: 代理出口).
	directRes := newFakeResolver(map[string][]netip.Addr{
		"node.airport.test": {badOnEthGoodOnWifi, alwaysGoodIP},
		"www.baidu.test":    {directWebIP1, directWebIP2},
	})

	// 1) Dial proxy node through Direct (WithResolver(directRes) + WithInterface("Ethernet")):
	//    badOnEthGoodOnWifi fails on Ethernet while alwaysGoodIP succeeds.
	ethDialer := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		if host == badOnEthGoodOnWifi.String() {
			return nil, errors.New("unreachable on intranet ethernet")
		}
		time.Sleep(20 * time.Millisecond)
		return dialRealListener(ctx, listenerAddr, host)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	connEth, err := DialContext(ctx, "tcp", net.JoinHostPort("node.airport.test", port),
		WithResolver(directRes),
		WithInterface("Ethernet"),
		WithNetDialer(ethDialer),
	)
	if err != nil {
		t.Fatalf("dialer-proxy Ethernet dial failed: %v", err)
	}
	_ = connEth.Close()

	// Ethernet scope must now cool down badOnEthGoodOnWifi.
	ethCandidates := pool.SelectCandidates("tcp", "node.airport.test", port, "Ethernet", []netip.Addr{badOnEthGoodOnWifi, alwaysGoodIP}, nil)
	if len(ethCandidates) != 1 || ethCandidates[0] != alwaysGoodIP {
		t.Fatalf("expected Ethernet scope to exclude %s, got %v", badOnEthGoodOnWifi, ethCandidates)
	}

	// 2) Wi-Fi scope ("WLAN") must NOT be poisoned by Ethernet's failure!
	//    Dialing via WithInterface("WLAN") must still allow badOnEthGoodOnWifi to race and win!
	wifiDialer := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		if host == badOnEthGoodOnWifi.String() {
			return dialRealListener(ctx, listenerAddr, host)
		}
		select {
		case <-time.After(250 * time.Millisecond):
			return dialRealListener(ctx, listenerAddr, host)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})

	connWifi, err := DialContext(ctx, "tcp", net.JoinHostPort("node.airport.test", port),
		WithResolver(directRes),
		WithInterface("WLAN"),
		WithNetDialer(wifiDialer),
	)
	if err != nil {
		t.Fatalf("dialer-proxy WLAN dial failed: %v", err)
	}
	defer connWifi.Close()

	if tc := unwrapTrackingConn(t, connWifi); tc.tag != badOnEthGoodOnWifi.String() {
		t.Fatalf("expected WLAN scope to still use fast IP %s unaffected by Ethernet failure, got %s", badOnEthGoodOnWifi, tc.tag)
	}

	// 3) Non-proxy direct website ("www.baidu.test") with the EXACT same DirectHostResolver + WLAN
	//    must NOT match proxy pool or race!
	var webIP2Dialed atomic.Int32
	webDialer := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		if host == directWebIP2.String() {
			webIP2Dialed.Add(1)
		}
		time.Sleep(25 * time.Millisecond)
		return dialRealListener(ctx, listenerAddr, host)
	})

	connWeb, err := DialContext(ctx, "tcp", net.JoinHostPort("www.baidu.test", port),
		WithResolver(directRes),
		WithInterface("WLAN"),
		WithNetDialer(webDialer),
	)
	if err != nil {
		t.Fatalf("direct website dial failed: %v", err)
	}
	defer connWeb.Close()

	if tc := connWeb.(*trackingConn); tc.tag != directWebIP1.String() {
		t.Fatalf("expected serial dial to directWebIP1 %s, got %s", directWebIP1, tc.tag)
	}
	if webIP2Dialed.Load() != 0 {
		t.Fatalf("non-proxy direct website unexpectedly triggered proxy racing (%d dials to ip2)", webIP2Dialed.Load())
	}
}

func TestOrderCandidatesByPreferAndBuildDialScope(t *testing.T) {
	v4a := netip.MustParseAddr("198.51.100.1")
	v4b := netip.MustParseAddr("198.51.100.2")
	v6a := netip.MustParseAddr("2001:db8::1")
	v6b := netip.MustParseAddr("2001:db8::2")

	in := []netip.Addr{v6a, v4a, v6b, v4b}

	// No preference preserves exact health/RTT order.
	gotNone := orderCandidatesByPrefer("tcp", in, 0)
	if len(gotNone) != 4 || gotNone[0] != v6a || gotNone[1] != v4a || gotNone[2] != v6b || gotNone[3] != v4b {
		t.Fatalf("unexpected order for prefer=0: %v", gotNone)
	}

	// Prefer IPv4 puts IPv4 first while preserving relative order inside each family.
	gotV4 := orderCandidatesByPrefer("tcp", in, 4)
	if len(gotV4) != 4 || gotV4[0] != v4a || gotV4[1] != v4b || gotV4[2] != v6a || gotV4[3] != v6b {
		t.Fatalf("unexpected order for prefer=4: %v", gotV4)
	}

	// Prefer IPv6 puts IPv6 first while preserving relative order inside each family.
	gotV6 := orderCandidatesByPrefer("tcp", in, 6)
	if len(gotV6) != 4 || gotV6[0] != v6a || gotV6[1] != v6b || gotV6[2] != v4a || gotV6[3] != v4b {
		t.Fatalf("unexpected order for prefer=6: %v", gotV6)
	}

	// Scope helper checks.
	if s := buildDialScope(option{}); s != "" {
		t.Fatalf("expected empty scope, got %q", s)
	}
	if s := buildDialScope(option{interfaceName: "WLAN"}); s != "WLAN" {
		t.Fatalf("expected WLAN scope, got %q", s)
	}
	if s := buildDialScope(option{routingMark: 255}); s != "#255" {
		t.Fatalf("expected #255 scope, got %q", s)
	}
	if s := buildDialScope(option{interfaceName: "WLAN", routingMark: 255}); s != "WLAN#255" {
		t.Fatalf("expected WLAN#255 scope, got %q", s)
	}
}

func TestProxyRaceCanceledContextDoesNotPenalizeOrRefresh(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	ip1 := netip.MustParseAddr("198.51.100.101")
	ip2 := netip.MustParseAddr("198.51.100.102")

	base := newFakeResolver(map[string][]netip.Addr{
		"proxy.cancel.test": {ip1, ip2},
	})
	pool := resolver.NewProxyPoolResolver(base, testPoolConfig())
	defer pool.Close()

	// Seed pool initially with a healthy probe and let initial sampling/probing finish.
	pool.SelectCandidates("tcp", "proxy.cancel.test", port, "", []netip.Addr{ip1, ip2}, func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return dialRealListener(ctx, listenerAddr, ip.String())
	})
	waitUntil(t, time.Second, func() bool {
		return base.uncachedCalls.Load() >= 1
	}, "expected initial pool sampling to finish")
	time.Sleep(50 * time.Millisecond)
	beforeUncached := base.uncachedCalls.Load()

	started := make(chan struct{}, 2)
	blockDialer := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		time.Sleep(15 * time.Millisecond)
		cancel()
	}()

	_, err := raceProxyDialContext(ctx, pool, "tcp", "proxy.cancel.test", []netip.Addr{ip1, ip2}, port, option{netDialer: blockDialer})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	time.Sleep(50 * time.Millisecond)

	// Neither IP should be cooled down/excluded, and no background refresh should be triggered.
	candidates := pool.SelectCandidates("tcp", "proxy.cancel.test", port, "", []netip.Addr{ip1, ip2}, nil)
	if len(candidates) != 2 {
		t.Fatalf("expected both IPs to remain healthy after parent ctx cancel, got %v", candidates)
	}
	if base.uncachedCalls.Load() != beforeUncached {
		t.Fatalf("expected no refresh on parent ctx cancel, uncached calls went from %d to %d", beforeUncached, base.uncachedCalls.Load())
	}
}

func seedPoolWithProbe(
	t *testing.T,
	pool *resolver.ProxyPoolResolver,
	base *fakeProxyBaseResolver,
	host, port, scope string,
	ips []netip.Addr,
	listenerAddr string,
	rtts map[netip.Addr]time.Duration,
) {
	t.Helper()
	var mu sync.Mutex
	probed := make(map[netip.Addr]bool, len(ips))
	probeFn := func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		if d := rtts[ip]; d > 0 {
			select {
			case <-time.After(d):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		c, err := dialRealListener(ctx, listenerAddr, ip.String())
		if err == nil {
			mu.Lock()
			probed[ip] = true
			mu.Unlock()
		}
		return c, err
	}

	pool.SelectCandidateWaves("tcp", host, port, scope, ips, probeFn)
	waitUntil(t, 2*time.Second, func() bool {
		if base.uncachedCalls.Load() < 1 {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		for _, ip := range ips {
			if !probed[ip] {
				return false
			}
		}
		return true
	}, "expected initial pool sampling and active TCP probing to finish")
	time.Sleep(30 * time.Millisecond)
}

func TestProxyRaceHandshakeFailurePreventsFastBrokenIPFromStealingRace(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	fastBrokenIP := netip.MustParseAddr("198.51.100.111")
	healthyIP := netip.MustParseAddr("198.51.100.112")
	host := "proxy.hs-fastbroken.test"

	resolver.SetProxyProbeDialer(func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return dialRealListener(ctx, listenerAddr, ip.String())
	})

	base := newFakeResolver(map[string][]netip.Addr{
		host: {fastBrokenIP, healthyIP},
	})
	cfg := testPoolConfig()
	cfg.BaseCooldown = 120 * time.Millisecond
	cfg.MaxCooldown = 5 * time.Second
	cfg.RaceCount = 3
	cfg.RaceStaggerDelay = 0
	pool := resolver.NewProxyPoolResolver(base, cfg)
	defer pool.Close()

	// Active TCP probing marks both IPs TCP-healthy (fastBrokenIP ~5ms, healthyIP ~55ms).
	seedPoolWithProbe(t, pool, base, host, port, "", []netip.Addr{fastBrokenIP, healthyIP}, listenerAddr, map[netip.Addr]time.Duration{
		fastBrokenIP: 5 * time.Millisecond,
		healthyIP:    55 * time.Millisecond,
	})

	makeTimedDialer := func(fastCount, healthyCount *atomic.Int32) NetDialer {
		return NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			ipStr, _, _ := net.SplitHostPort(address)
			switch ipStr {
			case fastBrokenIP.String():
				if fastCount != nil {
					fastCount.Add(1)
				}
				select {
				case <-time.After(5 * time.Millisecond):
					return dialRealListener(ctx, listenerAddr, ipStr)
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			case healthyIP.String():
				if healthyCount != nil {
					healthyCount.Add(1)
				}
				select {
				case <-time.After(55 * time.Millisecond):
					return dialRealListener(ctx, listenerAddr, ipStr)
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			default:
				return nil, errors.New("unexpected ip: " + ipStr)
			}
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1) Initially both IPs are clean primary: fastBrokenIP wins simultaneous TCP race.
	conn1, err := DialContext(ctx, "tcp", net.JoinHostPort(host, port),
		WithResolver(pool),
		WithNetDialer(makeTimedDialer(nil, nil)),
	)
	if err != nil {
		t.Fatalf("first DialContext failed: %v", err)
	}
	if tc := unwrapTrackingConn(t, conn1); tc.tag != fastBrokenIP.String() {
		_ = conn1.Close()
		t.Fatalf("expected initial winner %s, got %s", fastBrokenIP, tc.tag)
	}
	if resolver.ProxyConnHandshakeFailed(conn1) {
		_ = conn1.Close()
		t.Fatalf("expected handshakeFailed=false before reporting failure")
	}

	// Simulate REALITY/TLS handshake abort (e.g. Windows wsarecv aborted) on fastBrokenIP.
	resolver.ReportProxyHandshakeResult(ctx, conn1, errors.New("read tcp: wsarecv: An established connection was aborted by the software in your host machine."))
	if !resolver.ProxyConnHandshakeFailed(conn1) {
		_ = conn1.Close()
		t.Fatalf("expected ProxyConnHandshakeFailed=true after reporting handshake abort")
	}
	_ = conn1.Close()

	// 2) Immediately after handshake failure (hard cooldown active): fastBrokenIP is skipped
	//    and healthyIP is picked without dialing fastBrokenIP.
	var fastDialed2, healthyDialed2 atomic.Int32
	conn2, err := DialContext(ctx, "tcp", net.JoinHostPort(host, port),
		WithResolver(pool),
		WithNetDialer(makeTimedDialer(&fastDialed2, &healthyDialed2)),
	)
	if err != nil {
		t.Fatalf("second DialContext failed: %v", err)
	}
	if tc := unwrapTrackingConn(t, conn2); tc.tag != healthyIP.String() {
		_ = conn2.Close()
		t.Fatalf("expected healthyIP %s during cooldown, got %s", healthyIP, tc.tag)
	}
	resolver.ReportProxyHandshakeResult(ctx, conn2, nil)
	if resolver.ProxyConnHandshakeFailed(conn2) {
		_ = conn2.Close()
		t.Fatalf("expected handshakeFailed=false after reporting handshake success")
	}
	_ = conn2.Close()
	if fastDialed2.Load() != 0 {
		t.Fatalf("expected fastBrokenIP to be skipped during hard cooldown, dialed %d times", fastDialed2.Load())
	}

	// 3) Wait until hard cooldown (120ms) expires while still inside Tier-2 backup decay window (5s).
	waitUntil(t, time.Second, func() bool {
		p, b := pool.SelectCandidateWaves("tcp", host, port, "", []netip.Addr{fastBrokenIP, healthyIP}, nil)
		return len(p) == 1 && p[0] == healthyIP && len(b) == 1 && b[0] == fastBrokenIP
	}, "expected fastBrokenIP to move into Tier-2 backup wave after hard cooldown expiry")

	// Even with simultaneous racing (stagger=0, RaceCount=3) and fastBrokenIP being much faster
	// at TCP, wave 1 must ONLY race clean primary [healthyIP] so fastBrokenIP cannot steal the race.
	var fastDialed3, healthyDialed3 atomic.Int32
	conn3, err := DialContext(ctx, "tcp", net.JoinHostPort(host, port),
		WithResolver(pool),
		WithNetDialer(makeTimedDialer(&fastDialed3, &healthyDialed3)),
	)
	if err != nil {
		t.Fatalf("third DialContext failed: %v", err)
	}
	defer conn3.Close()

	if tc := unwrapTrackingConn(t, conn3); tc.tag != healthyIP.String() {
		t.Fatalf("expected healthyIP %s to win while fastBrokenIP is in backup wave, got %s", healthyIP, tc.tag)
	}
	if fastDialed3.Load() != 0 {
		t.Fatalf("expected degraded backup IP not to be dialed in primary simultaneous race, dialed %d times", fastDialed3.Load())
	}
	if healthyDialed3.Load() == 0 {
		t.Fatalf("expected healthyIP to be dialed in primary wave")
	}
}

func TestProxyRaceFallbackToDegradedBackupAndRecoveryOnHandshakeSuccess(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	degradedIP := netip.MustParseAddr("198.51.100.121")
	primaryIP := netip.MustParseAddr("198.51.100.122")
	host := "proxy.hs-fallback.test"

	resolver.SetProxyProbeDialer(func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return dialRealListener(ctx, listenerAddr, ip.String())
	})

	base := newFakeResolver(map[string][]netip.Addr{
		host: {degradedIP, primaryIP},
	})
	cfg := testPoolConfig()
	cfg.BaseCooldown = 100 * time.Millisecond
	cfg.MaxCooldown = 5 * time.Second
	cfg.RaceCount = 3
	cfg.RaceStaggerDelay = 0
	pool := resolver.NewProxyPoolResolver(base, cfg)
	defer pool.Close()

	seedPoolWithProbe(t, pool, base, host, port, "", []netip.Addr{degradedIP, primaryIP}, listenerAddr, map[netip.Addr]time.Duration{
		degradedIP: 5 * time.Millisecond,
		primaryIP:  50 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1) degradedIP wins initial race, then fails REALITY handshake.
	dial1 := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		ipStr, _, _ := net.SplitHostPort(address)
		delay := 5 * time.Millisecond
		if ipStr == primaryIP.String() {
			delay = 55 * time.Millisecond
		}
		select {
		case <-time.After(delay):
			return dialRealListener(ctx, listenerAddr, ipStr)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	conn1, err := DialContext(ctx, "tcp", net.JoinHostPort(host, port),
		WithResolver(pool),
		WithNetDialer(dial1),
	)
	if err != nil {
		t.Fatalf("initial DialContext failed: %v", err)
	}
	if tc := unwrapTrackingConn(t, conn1); tc.tag != degradedIP.String() {
		_ = conn1.Close()
		t.Fatalf("expected degradedIP %s to win initial race, got %s", degradedIP, tc.tag)
	}
	resolver.ReportProxyHandshakeResult(ctx, conn1, errors.New("REALITY authentication failed"))
	_ = conn1.Close()

	// Wait until hard cooldown expires so degradedIP sits in Tier-2 backup.
	waitUntil(t, time.Second, func() bool {
		p, b := pool.SelectCandidateWaves("tcp", host, port, "", []netip.Addr{degradedIP, primaryIP}, nil)
		return len(p) == 1 && p[0] == primaryIP && len(b) == 1 && b[0] == degradedIP
	}, "expected primary=[primaryIP], backup=[degradedIP] after cooldown expiry")

	// 2) All primary IPs fail TCP dial: raceProxyDialContext must fall back to backup degradedIP.
	var orderMu sync.Mutex
	var dialOrder []string
	fallbackDialer := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		ipStr, _, _ := net.SplitHostPort(address)
		orderMu.Lock()
		dialOrder = append(dialOrder, ipStr)
		orderMu.Unlock()
		if ipStr == primaryIP.String() {
			return nil, errors.New("connection refused")
		}
		return dialRealListener(ctx, listenerAddr, ipStr)
	})

	conn2, err := DialContext(ctx, "tcp", net.JoinHostPort(host, port),
		WithResolver(pool),
		WithNetDialer(fallbackDialer),
	)
	if err != nil {
		t.Fatalf("fallback DialContext failed: %v", err)
	}
	if tc := unwrapTrackingConn(t, conn2); tc.tag != degradedIP.String() {
		_ = conn2.Close()
		t.Fatalf("expected fallback winner %s, got %s", degradedIP, tc.tag)
	}

	orderMu.Lock()
	gotOrder := append([]string(nil), dialOrder...)
	orderMu.Unlock()
	if len(gotOrder) != 2 || gotOrder[0] != primaryIP.String() || gotOrder[1] != degradedIP.String() {
		_ = conn2.Close()
		t.Fatalf("expected dial order [%s, %s], got %v", primaryIP, degradedIP, gotOrder)
	}

	// 3) Handshake succeeds on the fallback backup IP -> recovers back into primary!
	resolver.ReportProxyHandshakeResult(ctx, conn2, nil)
	if resolver.ProxyConnHandshakeFailed(conn2) {
		_ = conn2.Close()
		t.Fatalf("expected handshakeFailed=false after successful fallback handshake")
	}
	_ = conn2.Close()

	// Restore primaryIP TCP health so both IPs are evaluated as healthy and verify degradedIP
	// is back in primary (not backup).
	pool.RecordDialSuccess(host, port, "", primaryIP, 50*time.Millisecond)
	primary, backup := pool.SelectCandidateWaves("tcp", host, port, "", []netip.Addr{degradedIP, primaryIP}, nil)
	if len(backup) != 0 {
		t.Fatalf("expected backup wave to be empty after degradedIP recovered, got backup=%v", backup)
	}
	foundDegraded := false
	foundPrimary := false
	for _, ip := range primary {
		if ip == degradedIP {
			foundDegraded = true
		}
		if ip == primaryIP {
			foundPrimary = true
		}
	}
	if !foundDegraded || !foundPrimary {
		t.Fatalf("expected both recovered %s and %s in primary wave, got primary=%v", degradedIP, primaryIP, primary)
	}
}

func TestProxyRacePrimaryOverflowExhaustedBeforeBackup(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	p1 := netip.MustParseAddr("198.51.100.131")
	p2 := netip.MustParseAddr("198.51.100.132")
	p3 := netip.MustParseAddr("198.51.100.133")
	b1 := netip.MustParseAddr("198.51.100.134")
	host := "proxy.hs-overflow.test"

	resolver.SetProxyProbeDialer(func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return dialRealListener(ctx, listenerAddr, ip.String())
	})

	base := newFakeResolver(map[string][]netip.Addr{
		host: {p1, p2, p3, b1},
	})
	cfg := testPoolConfig()
	cfg.BaseCooldown = 100 * time.Millisecond
	cfg.MaxCooldown = 5 * time.Second
	cfg.RaceCount = 2
	cfg.RaceStaggerDelay = 0
	pool := resolver.NewProxyPoolResolver(base, cfg)
	defer pool.Close()

	seedPoolWithProbe(t, pool, base, host, port, "", []netip.Addr{p1, p2, p3, b1}, listenerAddr, nil)

	// Deterministic RTT ordering: b1 fastest, then p1 < p2 < p3.
	pool.RecordDialSuccess(host, port, "", b1, 2*time.Millisecond)
	pool.RecordDialSuccess(host, port, "", p1, 10*time.Millisecond)
	pool.RecordDialSuccess(host, port, "", p2, 20*time.Millisecond)
	pool.RecordDialSuccess(host, port, "", p3, 40*time.Millisecond)

	// Degrade b1 via handshake failure and wait until hard cooldown expires into backup wave.
	pool.RecordHandshakeFailure(host, port, "", b1, time.Now(), errors.New("wsarecv aborted"))
	waitUntil(t, time.Second, func() bool {
		p, b := pool.SelectCandidateWaves("tcp", host, port, "", []netip.Addr{p1, p2, p3, b1}, nil)
		return len(p) == 3 && len(b) == 1 && b[0] == b1
	}, "expected 3 clean primary IPs and 1 degraded backup IP")

	// Wave 1 = [p1, p2] both fail; remaining primary [p3] succeeds slowly; backup b1 must NEVER be dialed.
	var b1Dialed atomic.Int32
	dialerFn := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		ipStr, _, _ := net.SplitHostPort(address)
		switch ipStr {
		case p1.String(), p2.String():
			return nil, errors.New("connection refused")
		case p3.String():
			select {
			case <-time.After(35 * time.Millisecond):
				return dialRealListener(ctx, listenerAddr, ipStr)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		case b1.String():
			b1Dialed.Add(1)
			return dialRealListener(ctx, listenerAddr, ipStr)
		default:
			return nil, errors.New("unexpected ip: " + ipStr)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := DialContext(ctx, "tcp", net.JoinHostPort(host, port),
		WithResolver(pool),
		WithNetDialer(dialerFn),
	)
	if err != nil {
		t.Fatalf("overflow primary DialContext failed: %v", err)
	}
	defer conn.Close()

	if tc := unwrapTrackingConn(t, conn); tc.tag != p3.String() {
		t.Fatalf("expected remaining primary IP %s to win before backup, got %s", p3, tc.tag)
	}
	if b1Dialed.Load() != 0 {
		t.Fatalf("expected degraded backup IP %s not to be dialed while remaining primary IP succeeded, dialed %d times", b1, b1Dialed.Load())
	}
}

func TestProxyRaceDialerProxyHandshakeFeedbackScopeIsolation(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	badOnWlanIP := netip.MustParseAddr("198.51.100.141")
	goodIP := netip.MustParseAddr("198.51.100.142")
	host := "node.hs-scope.test"

	resolver.SetProxyProbeDialer(func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return dialRealListener(ctx, listenerAddr, ip.String())
	})

	proxyBase := newFakeResolver(map[string][]netip.Addr{
		host: {badOnWlanIP, goodIP},
	})
	cfg := testPoolConfig()
	cfg.BaseCooldown = 30 * time.Second
	cfg.MaxCooldown = 2 * time.Minute
	pool := resolver.NewProxyPoolResolver(proxyBase, cfg)
	defer pool.Close()
	pool.RegisterProxyHosts([]string{host})
	resolver.ProxyServerHostResolver = pool

	// Simulate DirectHostResolver (non-pool resolver used by dialer-proxy -> Direct outbound).
	directRes := newFakeResolver(map[string][]netip.Addr{
		host: {badOnWlanIP, goodIP},
	})

	// Seed WLAN scope so initial sampling & probing settle before assertions.
	seedPoolWithProbe(t, pool, proxyBase, host, port, "WLAN", []netip.Addr{badOnWlanIP, goodIP}, listenerAddr, map[netip.Addr]time.Duration{
		badOnWlanIP: 5 * time.Millisecond,
		goodIP:      55 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1) Dial through simulated dialer-proxy (WithResolver(directRes) + WithInterface("WLAN")):
	//    badOnWlanIP wins TCP race fast.
	wlanDial1 := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		ipStr, _, _ := net.SplitHostPort(address)
		delay := 5 * time.Millisecond
		if ipStr == goodIP.String() {
			delay = 55 * time.Millisecond
		}
		select {
		case <-time.After(delay):
			return dialRealListener(ctx, listenerAddr, ipStr)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})

	connWlan1, err := DialContext(ctx, "tcp", net.JoinHostPort(host, port),
		WithResolver(directRes),
		WithInterface("WLAN"),
		WithNetDialer(wlanDial1),
	)
	if err != nil {
		t.Fatalf("dialer-proxy WLAN dial 1 failed: %v", err)
	}
	if tc := unwrapTrackingConn(t, connWlan1); tc.tag != badOnWlanIP.String() {
		_ = connWlan1.Close()
		t.Fatalf("expected badOnWlanIP %s to win initial WLAN race, got %s", badOnWlanIP, tc.tag)
	}

	// Wrap conn in multi-layer outer wrappers (simulating tcpTracker -> closeCallbackConn -> outbound.conn).
	wrapped := &outerNetConnWrapper{Conn: &outerUpstreamConn{Conn: connWlan1}}
	resolver.ReportProxyHandshakeResult(ctx, wrapped, errors.New("EOF"))
	if !resolver.ProxyConnHandshakeFailed(wrapped) || !resolver.ProxyConnHandshakeFailed(connWlan1) {
		_ = wrapped.Close()
		t.Fatalf("expected ReportProxyHandshakeResult to penetrate outer Upstream/NetConn wrappers")
	}
	_ = wrapped.Close()

	// 2) WLAN scope must cool down badOnWlanIP and skip it on the next dial.
	primaryWlan, backupWlan := pool.SelectCandidateWaves("tcp", host, port, "WLAN", []netip.Addr{badOnWlanIP, goodIP}, nil)
	if len(primaryWlan) != 1 || primaryWlan[0] != goodIP || len(backupWlan) != 0 {
		t.Fatalf("expected WLAN scope primary=[%s] backup=[], got primary=%v backup=%v", goodIP, primaryWlan, backupWlan)
	}

	var wlanBadDialed atomic.Int32
	wlanDial2 := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		ipStr, _, _ := net.SplitHostPort(address)
		if ipStr == badOnWlanIP.String() {
			wlanBadDialed.Add(1)
		}
		return dialRealListener(ctx, listenerAddr, ipStr)
	})
	connWlan2, err := DialContext(ctx, "tcp", net.JoinHostPort(host, port),
		WithResolver(directRes),
		WithInterface("WLAN"),
		WithNetDialer(wlanDial2),
	)
	if err != nil {
		t.Fatalf("dialer-proxy WLAN dial 2 failed: %v", err)
	}
	if tc := unwrapTrackingConn(t, connWlan2); tc.tag != goodIP.String() {
		_ = connWlan2.Close()
		t.Fatalf("expected second WLAN dial to pick goodIP %s, got %s", goodIP, tc.tag)
	}
	_ = connWlan2.Close()
	if wlanBadDialed.Load() != 0 {
		t.Fatalf("expected badOnWlanIP to be skipped on WLAN after handshake failure, dialed %d times", wlanBadDialed.Load())
	}

	// 3) Ethernet scope and default empty scope must remain completely unaffected!
	primaryEth, backupEth := pool.SelectCandidateWaves("tcp", host, port, "Ethernet", []netip.Addr{badOnWlanIP, goodIP}, nil)
	if len(primaryEth) != 2 || len(backupEth) != 0 {
		t.Fatalf("expected Ethernet scope unaffected (2 primary, 0 backup), got primary=%v backup=%v", primaryEth, backupEth)
	}
	primaryDefault, backupDefault := pool.SelectCandidateWaves("tcp", host, port, "", []netip.Addr{badOnWlanIP, goodIP}, nil)
	if len(primaryDefault) != 2 || len(backupDefault) != 0 {
		t.Fatalf("expected default scope unaffected (2 primary, 0 backup), got primary=%v backup=%v", primaryDefault, backupDefault)
	}

	// Dialing on Ethernet still allows fast badOnWlanIP to win!
	ethDial := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		ipStr, _, _ := net.SplitHostPort(address)
		if ipStr == badOnWlanIP.String() {
			return dialRealListener(ctx, listenerAddr, ipStr)
		}
		select {
		case <-time.After(120 * time.Millisecond):
			return dialRealListener(ctx, listenerAddr, ipStr)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	connEth, err := DialContext(ctx, "tcp", net.JoinHostPort(host, port),
		WithResolver(directRes),
		WithInterface("Ethernet"),
		WithNetDialer(ethDial),
	)
	if err != nil {
		t.Fatalf("dialer-proxy Ethernet dial failed: %v", err)
	}
	defer connEth.Close()
	if tc := unwrapTrackingConn(t, connEth); tc.tag != badOnWlanIP.String() {
		t.Fatalf("expected Ethernet scope to remain unaffected and pick fast IP %s, got %s", badOnWlanIP, tc.tag)
	}
}

func TestProxyRaceTrackProxyConnAllReturnPaths(t *testing.T) {
	saveGlobals(t)
	listenerAddr, port := startLocalTCPServer(t)

	resolver.SetProxyProbeDialer(func(ctx context.Context, network string, ip netip.Addr, p string) (net.Conn, error) {
		return dialRealListener(ctx, listenerAddr, ip.String())
	})

	cases := []struct {
		name    string
		host    string
		waveLen int
		stagger time.Duration
		hsErr   error
		wantCD  bool
	}{
		{
			name:    "SingleIP",
			host:    "proxy.track-single.test",
			waveLen: 1,
			stagger: 0,
			hsErr:   errors.New("tls: bad record MAC"),
			wantCD:  true,
		},
		{
			name:    "Simultaneous",
			host:    "proxy.track-simul.test",
			waveLen: 2,
			stagger: 0,
			hsErr:   errors.New("wsarecv: connection reset by peer"),
			wantCD:  true,
		},
		{
			name:    "Staggered",
			host:    "proxy.track-stagger.test",
			waveLen: 2,
			stagger: 150 * time.Millisecond,
			hsErr:   errors.New("REALITY authentication failed"),
			wantCD:  true,
		},
		{
			name:    "CanceledHandshakeNotPenalized",
			host:    "proxy.track-cancel.test",
			waveLen: 1,
			stagger: 0,
			hsErr:   context.Canceled,
			wantCD:  false,
		},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip1 := netip.MustParseAddr("198.51.100." + string(rune('1'+idx)) + "1")
			ip2 := netip.MustParseAddr("198.51.100." + string(rune('1'+idx)) + "2")

			base := newFakeResolver(map[string][]netip.Addr{
				tc.host: {ip1, ip2},
			})
			cfg := testPoolConfig()
			cfg.BaseCooldown = 30 * time.Second
			pool := resolver.NewProxyPoolResolver(base, cfg)
			defer pool.Close()

			dialFn := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
				ipStr, _, _ := net.SplitHostPort(address)
				if ipStr == ip2.String() {
					select {
					case <-time.After(150 * time.Millisecond):
						return dialRealListener(ctx, listenerAddr, ipStr)
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return dialRealListener(ctx, listenerAddr, ipStr)
			})

			wave := []netip.Addr{ip1}
			if tc.waveLen == 2 {
				wave = []netip.Addr{ip1, ip2}
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			conn, ok, errs := raceIPs(ctx, pool, "tcp", tc.host, "", wave, port, option{netDialer: dialFn}, tc.stagger)
			if !ok || conn == nil {
				t.Fatalf("raceIPs failed: %v", errs)
			}
			defer conn.Close()

			if got := unwrapTrackingConn(t, conn); got.tag != ip1.String() {
				t.Fatalf("expected winner %s, got %s", ip1, got.tag)
			}

			resolver.ReportProxyHandshakeResult(ctx, conn, tc.hsErr)
			if gotFailed := resolver.ProxyConnHandshakeFailed(conn); gotFailed != tc.wantCD {
				t.Fatalf("ProxyConnHandshakeFailed=%v, want %v", gotFailed, tc.wantCD)
			}

			primary, backup := pool.SelectCandidateWaves("tcp", tc.host, port, "", []netip.Addr{ip1, ip2}, nil)
			if tc.wantCD {
				if len(primary) != 1 || primary[0] != ip2 || len(backup) != 0 {
					t.Fatalf("expected ip1 cooled down so primary=[%s] backup=[], got primary=%v backup=%v", ip2, primary, backup)
				}
			} else {
				if len(primary) != 2 || len(backup) != 0 {
					t.Fatalf("expected canceled handshake not to penalize ip1 (2 primary, 0 backup), got primary=%v backup=%v", primary, backup)
				}
			}
		})
	}
}
