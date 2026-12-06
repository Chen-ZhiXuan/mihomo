package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/trie"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type fakeUncachedResolver struct {
	valid bool

	mu               sync.Mutex
	cachedIPs        []netip.Addr
	cachedErr        error
	rotatingIPs      [][]netip.Addr
	uncachedErr      error
	uncachedIdx      int
	cachedCalls      atomic.Int64
	uncachedCalls    atomic.Int64
	clearCacheCalls  atomic.Int64
	resetConnCalls   atomic.Int64
	uncachedCallback func(callNum int64)
}

func (f *fakeUncachedResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	f.cachedCalls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cachedErr != nil {
		return nil, f.cachedErr
	}
	return append([]netip.Addr(nil), f.cachedIPs...), nil
}

func (f *fakeUncachedResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := f.LookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	return filterByLookupFamily(ips, lookupFamilyV4), nil
}

func (f *fakeUncachedResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := f.LookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	return filterByLookupFamily(ips, lookupFamilyV6), nil
}

func (f *fakeUncachedResolver) LookupIPUncached(ctx context.Context, host string) ([]netip.Addr, error) {
	n := f.uncachedCalls.Add(1)
	if f.uncachedCallback != nil {
		f.uncachedCallback(n)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.uncachedErr != nil {
		return nil, f.uncachedErr
	}
	if len(f.rotatingIPs) == 0 {
		return append([]netip.Addr(nil), f.cachedIPs...), nil
	}
	idx := f.uncachedIdx % len(f.rotatingIPs)
	f.uncachedIdx++
	return append([]netip.Addr(nil), f.rotatingIPs[idx]...), nil
}

func (f *fakeUncachedResolver) LookupIPv4Uncached(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := f.LookupIPUncached(ctx, host)
	if err != nil {
		return nil, err
	}
	return filterByLookupFamily(ips, lookupFamilyV4), nil
}

func (f *fakeUncachedResolver) LookupIPv6Uncached(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := f.LookupIPUncached(ctx, host)
	if err != nil {
		return nil, err
	}
	return filterByLookupFamily(ips, lookupFamilyV6), nil
}

func (f *fakeUncachedResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeUncachedResolver) ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeUncachedResolver) Invalid() bool {
	return f.valid
}

func (f *fakeUncachedResolver) ClearCache() {
	f.clearCacheCalls.Add(1)
}

func (f *fakeUncachedResolver) ResetConnection() {
	f.resetConnCalls.Add(1)
}

type fakeEnhancer struct {
	prefix netip.Prefix
}

func (e *fakeEnhancer) FakeIPEnabled() bool                    { return true }
func (e *fakeEnhancer) MappingEnabled() bool                   { return false }
func (e *fakeEnhancer) IsFakeIP(ip netip.Addr) bool            { return e.prefix.Contains(ip.Unmap()) }
func (e *fakeEnhancer) IsFakeBroadcastIP(netip.Addr) bool      { return false }
func (e *fakeEnhancer) IsExistFakeIP(netip.Addr) bool          { return false }
func (e *fakeEnhancer) FindHostByIP(netip.Addr) (string, bool) { return "", false }
func (e *fakeEnhancer) FlushFakeIP() error                     { return nil }
func (e *fakeEnhancer) InsertHostByIP(netip.Addr, string)      {}
func (e *fakeEnhancer) StoreFakePoolState()                    {}

type dummyConn struct {
	closed atomic.Bool
}

func (c *dummyConn) Read([]byte) (int, error)         { return 0, nil }
func (c *dummyConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *dummyConn) Close() error                     { c.closed.Store(true); return nil }
func (c *dummyConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *dummyConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *dummyConn) SetDeadline(time.Time) error      { return nil }
func (c *dummyConn) SetReadDeadline(time.Time) error  { return nil }
func (c *dummyConn) SetWriteDeadline(time.Time) error { return nil }

func TestDefaultAndNormalizeProxyIPPoolConfig(t *testing.T) {
	def := DefaultProxyIPPoolConfig()
	require.True(t, def.Enable)
	require.Equal(t, 8, def.SampleCount)
	require.Equal(t, 1000*time.Millisecond, def.SampleInterval)
	require.Equal(t, 2, def.MinPoolSize)
	require.Equal(t, 16, def.MaxPoolSize)
	require.Equal(t, 30*time.Minute, def.IPTTL)
	require.Equal(t, 2*time.Second, def.ProbeTimeout)
	require.Equal(t, 3, def.ProbeAttempts)
	require.Equal(t, 30*time.Second, def.BaseCooldown)
	require.Equal(t, 5*time.Minute, def.MaxCooldown)
	require.Equal(t, 3, def.RaceCount)
	require.Equal(t, time.Duration(0), def.RaceStaggerDelay)

	// Preserves Enable: false and fills non-positive numeric fields with defaults.
	norm := NormalizeProxyIPPoolConfig(ProxyIPPoolConfig{
		Enable:           false,
		RaceStaggerDelay: -10 * time.Millisecond,
	})
	require.False(t, norm.Enable)
	require.Equal(t, def.SampleCount, norm.SampleCount)
	require.Equal(t, def.SampleInterval, norm.SampleInterval)
	require.Equal(t, def.MinPoolSize, norm.MinPoolSize)
	require.Equal(t, def.MaxPoolSize, norm.MaxPoolSize)
	require.Equal(t, def.IPTTL, norm.IPTTL)
	require.Equal(t, def.ProbeTimeout, norm.ProbeTimeout)
	require.Equal(t, def.ProbeAttempts, norm.ProbeAttempts)
	require.Equal(t, def.BaseCooldown, norm.BaseCooldown)
	require.Equal(t, def.MaxCooldown, norm.MaxCooldown)
	require.Equal(t, def.RaceCount, norm.RaceCount)
	require.Equal(t, time.Duration(0), norm.RaceStaggerDelay)

	// Clamps MaxPoolSize >= MinPoolSize and MaxCooldown >= BaseCooldown, preserves explicit RaceStaggerDelay.
	norm2 := NormalizeProxyIPPoolConfig(ProxyIPPoolConfig{
		Enable:           true,
		MinPoolSize:      10,
		MaxPoolSize:      4,
		BaseCooldown:     2 * time.Minute,
		MaxCooldown:      30 * time.Second,
		RaceStaggerDelay: 150 * time.Millisecond,
	})
	require.True(t, norm2.Enable)
	require.Equal(t, 10, norm2.MaxPoolSize)
	require.Equal(t, 2*time.Minute, norm2.MaxCooldown)
	require.Equal(t, 150*time.Millisecond, norm2.RaceStaggerDelay)
}

func TestProxyPoolResolverInvalidAndLiteralIP(t *testing.T) {
	var nilPool *ProxyPoolResolver
	require.False(t, nilPool.Invalid())
	require.False(t, nilPool.Enabled())
	nilPool.Close()

	// Mihomo quirk: Invalid() returns true when resolver IS active/valid.
	enabledWithInvalidBase := NewProxyPoolResolver(&fakeUncachedResolver{valid: false}, ProxyIPPoolConfig{Enable: true})
	defer enabledWithInvalidBase.Close()
	require.True(t, enabledWithInvalidBase.Invalid())
	require.True(t, enabledWithInvalidBase.Enabled())

	disabledWithValidBase := NewProxyPoolResolver(&fakeUncachedResolver{valid: true}, ProxyIPPoolConfig{Enable: false})
	defer disabledWithValidBase.Close()
	require.True(t, disabledWithValidBase.Invalid())
	require.False(t, disabledWithValidBase.Enabled())

	disabledWithInvalidBase := NewProxyPoolResolver(&fakeUncachedResolver{valid: false}, ProxyIPPoolConfig{Enable: false})
	defer disabledWithInvalidBase.Close()
	require.False(t, disabledWithInvalidBase.Invalid())

	// Literal IP should bypass pooling and unmap IPv4-mapped IPv6.
	base := &fakeUncachedResolver{valid: true}
	pool := NewProxyPoolResolver(base, ProxyIPPoolConfig{Enable: true})
	defer pool.Close()

	ips, err := pool.LookupIPv4(context.Background(), "::ffff:1.2.3.4")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("1.2.3.4")}, ips)
	require.Zero(t, base.cachedCalls.Load())
	require.Zero(t, base.uncachedCalls.Load())

	_, err = pool.LookupIPv6(context.Background(), "1.2.3.4")
	require.ErrorIs(t, err, ErrIPVersion)
}

func TestMultiSampleCollectsRotatingIPsAndIncrementalProbing(t *testing.T) {
	oldDisableIPv6 := DisableIPv6
	DisableIPv6 = true
	defer func() { DisableIPv6 = oldDisableIPv6 }()

	rotating := make([][]netip.Addr, 8)
	expected := make([]netip.Addr, 8)
	for i := 0; i < 8; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("10.0.1.%d", i+1))
		rotating[i] = []netip.Addr{ip}
		expected[i] = ip
	}

	var probedBeforeAllSamples atomic.Bool
	var probedIPs sync.Map

	base := &fakeUncachedResolver{
		valid:       true,
		cachedIPs:   []netip.Addr{expected[0]},
		rotatingIPs: rotating,
	}

	probeFn := func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
		probedIPs.Store(ip, true)
		if base.uncachedCalls.Load() < 8 {
			probedBeforeAllSamples.Store(true)
		}
		return &dummyConn{}, nil
	}

	cfg := ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    8,
		SampleInterval: 15 * time.Millisecond,
		MinPoolSize:    2,
		MaxPoolSize:    16,
		ProbeTimeout:   500 * time.Millisecond,
		ProbeAttempts:  2,
	}
	pool := NewProxyPoolResolver(base, cfg)
	defer func() {
		pool.Close()
		pool.waitBackground()
	}()

	// Seed port target first via SelectCandidates so incremental probing runs during sampling.
	initCands := pool.SelectCandidates("tcp", "rotating.example.com.", "443", "", []netip.Addr{expected[0]}, probeFn)
	require.Equal(t, []netip.Addr{expected[0]}, initCands)

	pool.waitBackground()

	require.Equal(t, int64(8), base.uncachedCalls.Load(), "expected exactly 8 uncached DNS samples")
	require.True(t, probedBeforeAllSamples.Load(), "expected incremental probing before all 8 samples completed")

	allCands := pool.SelectCandidates("tcp", "ROTATING.EXAMPLE.COM", "443", "", nil, probeFn)
	require.ElementsMatch(t, expected, allCands)

	// Every discovered IP should have been probed.
	for _, ip := range expected {
		_, ok := probedIPs.Load(ip)
		require.True(t, ok, "expected IP %s to be probed", ip)
	}
}

func TestActiveTCPProbeFiltersDeadRanksRTTAndPenalizesPartialLoss(t *testing.T) {
	oldDisableIPv6 := DisableIPv6
	DisableIPv6 = true
	defer func() { DisableIPv6 = oldDisableIPv6 }()

	fastIP := netip.MustParseAddr("10.10.0.1")
	slowIP := netip.MustParseAddr("10.10.0.2")
	lossyIP := netip.MustParseAddr("10.10.0.3")
	deadIP := netip.MustParseAddr("10.10.0.4")

	var lossyAttempts atomic.Int32
	var closedConns atomic.Int32

	probeFn := func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
		switch ip {
		case fastIP:
			time.Sleep(5 * time.Millisecond)
			c := &dummyConn{}
			closedConns.Add(1)
			return c, nil
		case slowIP:
			time.Sleep(45 * time.Millisecond)
			return &dummyConn{}, nil
		case lossyIP:
			// Faster raw RTT than slowIP, but 1/3 attempts fail -> must rank strictly behind clean 3/3 IPs!
			time.Sleep(2 * time.Millisecond)
			if lossyAttempts.Add(1)%3 == 1 {
				return nil, errors.New("simulated packet loss")
			}
			return &dummyConn{}, nil
		case deadIP:
			return nil, errors.New("connection refused")
		default:
			return nil, errors.New("unexpected ip")
		}
	}

	base := &fakeUncachedResolver{
		valid:     true,
		cachedIPs: []netip.Addr{deadIP, lossyIP, slowIP, fastIP},
	}

	cfg := ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    1,
		SampleInterval: 5 * time.Millisecond,
		ProbeTimeout:   500 * time.Millisecond,
		ProbeAttempts:  3,
		BaseCooldown:   30 * time.Second,
		MaxCooldown:    2 * time.Minute,
	}
	pool := NewProxyPoolResolver(base, cfg)
	defer func() {
		pool.Close()
		pool.waitBackground()
	}()

	_ = pool.SelectCandidates("tcp", "probe.example.com", "443", "", []netip.Addr{deadIP, lossyIP, slowIP, fastIP}, probeFn)
	pool.waitBackground()

	// Dead IP must be excluded; clean 3/3 IPs ordered by RTT strictly ahead of lossy 2/3 IP.
	ranked := pool.SelectCandidates("tcp", "probe.example.com", "443", "", nil, probeFn)
	require.Equal(t, []netip.Addr{fastIP, slowIP, lossyIP}, ranked)

	// LookupIPv4 must also exclude dead IP via aggregate health.
	lookupRes, err := pool.LookupIPv4(context.Background(), "probe.example.com")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{fastIP, slowIP, lossyIP}, lookupRes)
}

func TestActiveTCPProbeWithRealLocalTCPListener(t *testing.T) {
	oldDisableIPv6 := DisableIPv6
	DisableIPv6 = true
	defer func() { DisableIPv6 = oldDisableIPv6 }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)

	// Reset global probe dialer to nil so fallback real net.Dialer is exercised.
	SetProxyProbeDialer(nil)

	loopback := netip.MustParseAddr("127.0.0.1")
	cfg := ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    1,
		SampleInterval: 5 * time.Millisecond,
		ProbeTimeout:   1 * time.Second,
		ProbeAttempts:  3,
	}
	pool := NewProxyPoolResolver(nil, cfg)
	defer func() {
		pool.Close()
		pool.waitBackground()
	}()

	_ = pool.SelectCandidates("tcp", "local-listener.example.com", port, "", []netip.Addr{loopback}, nil)
	pool.waitBackground()

	require.Equal(t, int32(3), accepted.Load(), "expected exactly 3 real TCP handshake probes on cold start (no redundant double probe)")
	cands := pool.SelectCandidates("tcp", "local-listener.example.com", port, "", nil, nil)
	require.Equal(t, []netip.Addr{loopback}, cands)
}

func TestPassiveFailureExponentialBackoffAndExclusion(t *testing.T) {
	oldDisableIPv6 := DisableIPv6
	DisableIPv6 = true
	defer func() { DisableIPv6 = oldDisableIPv6 }()

	ip1 := netip.MustParseAddr("10.20.0.1")
	ip2 := netip.MustParseAddr("10.20.0.2")
	ip3 := netip.MustParseAddr("10.20.0.3")

	base := &fakeUncachedResolver{
		valid:     true,
		cachedIPs: []netip.Addr{ip1, ip2, ip3},
	}

	cfg := ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    1,
		SampleInterval: 5 * time.Millisecond,
		BaseCooldown:   200 * time.Millisecond,
		MaxCooldown:    500 * time.Millisecond,
	}
	pool := NewProxyPoolResolver(base, cfg)
	defer func() {
		pool.Close()
		pool.waitBackground()
	}()

	// Seed pool and wait for initial sampling.
	_, err := pool.LookupIPv4(context.Background(), "cb.example.com")
	require.NoError(t, err)
	pool.waitBackground()

	// Seed target with an already-completed probe timestamp so passive feedback is tested directly.
	pool.mu.Lock()
	dp := pool.domains["cb.example.com"]
	ts := dp.getOrCreateTarget("443", "", nil)
	ts.lastProbe = time.Now()
	pool.mu.Unlock()

	// Mark ip2 and ip3 healthy with different RTTs.
	pool.RecordDialSuccess("cb.example.com", "443", "", ip3, 40*time.Millisecond)
	pool.RecordDialSuccess("cb.example.com", "443", "", ip2, 15*time.Millisecond)

	// 1st failure on ip1 -> BaseCooldown (200ms).
	t0 := time.Now()
	pool.RecordDialFailure("cb.example.com", "443", "", ip1)

	pool.mu.RLock()
	h1 := pool.domains["cb.example.com"].targets[targetKey{port: "443"}].health[ip1]
	cd1 := h1.cooldownUntil.Sub(t0)
	fc1 := h1.failCount
	pool.mu.RUnlock()
	require.Equal(t, 1, fc1)
	require.InDelta(t, float64(200*time.Millisecond), float64(cd1), float64(60*time.Millisecond))

	// Bad ip1 must be excluded from SelectCandidates and LookupIPv4.
	cands := pool.SelectCandidates("tcp", "cb.example.com", "443", "", nil, nil)
	require.Equal(t, []netip.Addr{ip2, ip3}, cands)

	lookupIPs, err := pool.LookupIPv4(context.Background(), "cb.example.com")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{ip2, ip3}, lookupIPs)

	// 2nd failure -> 2 * BaseCooldown (400ms).
	t1 := time.Now()
	pool.RecordDialFailure("cb.example.com", "443", "", ip1)
	pool.mu.RLock()
	cd2 := pool.domains["cb.example.com"].targets[targetKey{port: "443"}].health[ip1].cooldownUntil.Sub(t1)
	pool.mu.RUnlock()
	require.InDelta(t, float64(400*time.Millisecond), float64(cd2), float64(60*time.Millisecond))

	// 3rd failure -> capped at MaxCooldown (500ms).
	t2 := time.Now()
	pool.RecordDialFailure("cb.example.com", "443", "", ip1)
	pool.mu.RLock()
	cd3 := pool.domains["cb.example.com"].targets[targetKey{port: "443"}].health[ip1].cooldownUntil.Sub(t2)
	pool.mu.RUnlock()
	require.InDelta(t, float64(500*time.Millisecond), float64(cd3), float64(60*time.Millisecond))

	// Dial success recovers ip1 immediately and ranks it first with lowest RTT.
	pool.RecordDialSuccess("cb.example.com", "443", "", ip1, 5*time.Millisecond)
	candsAfterRecovery := pool.SelectCandidates("tcp", "cb.example.com", "443", "", nil, nil)
	require.Equal(t, []netip.Addr{ip1, ip2, ip3}, candsAfterRecovery)
	pool.waitBackground()
}

func TestAllCooledDownFallbackAndAutoRefresh(t *testing.T) {
	oldDisableIPv6 := DisableIPv6
	DisableIPv6 = true
	defer func() { DisableIPv6 = oldDisableIPv6 }()

	ip1 := netip.MustParseAddr("10.30.0.1")
	ip2 := netip.MustParseAddr("10.30.0.2")
	ip3 := netip.MustParseAddr("10.30.0.3")

	base := &fakeUncachedResolver{
		valid:     true,
		cachedIPs: []netip.Addr{ip1, ip2},
	}

	// Initially all probes fail (network outage on ip1, ip2).
	var allowIP3 atomic.Bool
	probeFn := func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
		if ip == ip3 && allowIP3.Load() {
			return &dummyConn{}, nil
		}
		return nil, errors.New("outage")
	}

	cfg := ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    1,
		SampleInterval: 5 * time.Millisecond,
		ProbeTimeout:   200 * time.Millisecond,
		ProbeAttempts:  1,
		BaseCooldown:   30 * time.Second,
		MaxCooldown:    2 * time.Minute,
	}
	pool := NewProxyPoolResolver(base, cfg)
	defer func() {
		pool.Close()
		pool.waitBackground()
	}()

	// Seed pool and finish initial probe (sets probeFn on target).
	_ = pool.SelectCandidates("tcp", "fallback.example.com", "443", "", []netip.Addr{ip1, ip2}, probeFn)
	pool.waitBackground()
	samplesBefore := base.uncachedCalls.Load()

	// Add extra failure to ip1 so ip1 has higher failCount than ip2.
	pool.RecordDialFailure("fallback.example.com", "443", "", ip1)
	pool.waitBackground()

	// Zero healthy IPs remained after RecordDialFailure, so auto-refresh must have triggered.
	require.Greater(t, base.uncachedCalls.Load(), samplesBefore, "expected RecordDialFailure to trigger background refresh when all IPs are unhealthy")

	samplesBeforeFallback := base.uncachedCalls.Load()

	// SelectCandidates must fall back to returning ALL candidates sorted by (failCount ASC, cooldownUntil ASC)
	// AND trigger background refresh.
	fallback := pool.SelectCandidates("tcp", "fallback.example.com", "443", "", nil, probeFn)
	require.Equal(t, []netip.Addr{ip2, ip1}, fallback)
	pool.waitBackground()
	require.Greater(t, base.uncachedCalls.Load(), samplesBeforeFallback, "expected all-unhealthy SelectCandidates fallback to trigger refresh")

	// Simulate self-healing: DNS rotates to healthy ip3 on refresh.
	allowIP3.Store(true)
	base.mu.Lock()
	base.cachedIPs = []netip.Addr{ip3}
	base.mu.Unlock()

	pool.TriggerRefresh("fallback.example.com", "443", "", probeFn)
	pool.waitBackground()

	healed := pool.SelectCandidates("tcp", "fallback.example.com", "443", "", nil, probeFn)
	require.Equal(t, []netip.Addr{ip3}, healed)
}

func TestStaticDefaultHostsPriorityAndNoPollution(t *testing.T) {
	oldHosts := DefaultHosts
	oldDisableIPv6 := DisableIPv6
	DisableIPv6 = true
	defer func() {
		DefaultHosts = oldHosts
		DisableIPv6 = oldDisableIPv6
	}()

	static1 := netip.MustParseAddr("10.40.0.1")
	static2 := netip.MustParseAddr("10.40.0.2")
	dnsIP := netip.MustParseAddr("10.99.0.1")

	hostsTrie := trie.New[HostValue]()
	hv, err := NewHostValueByIPs([]netip.Addr{static1, static2})
	require.NoError(t, err)
	require.NoError(t, hostsTrie.Insert("static-node.example.com", hv))
	DefaultHosts = NewHosts(hostsTrie)

	base := &fakeUncachedResolver{
		valid:     true,
		cachedIPs: []netip.Addr{dnsIP},
	}

	cfg := ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    4,
		SampleInterval: 5 * time.Millisecond,
		BaseCooldown:   30 * time.Second,
	}
	pool := NewProxyPoolResolver(base, cfg)
	defer func() {
		pool.Close()
		pool.waitBackground()
	}()

	// SelectCandidates must NOT trigger DNS sampling or merge DNS pool IPs.
	cands := pool.SelectCandidates("tcp", "static-node.example.com", "443", "", []netip.Addr{static1, static2}, nil)
	pool.waitBackground()
	require.ElementsMatch(t, []netip.Addr{static1, static2}, cands)
	require.Zero(t, base.cachedCalls.Load())
	require.Zero(t, base.uncachedCalls.Load())

	// Health state on static host still filters & ranks static resolvedIPs.
	pool.RecordDialFailure("static-node.example.com", "443", "", static1)
	pool.RecordDialSuccess("static-node.example.com", "443", "", static2, 10*time.Millisecond)
	pool.TriggerRefresh("static-node.example.com", "443", "", nil)
	pool.waitBackground()

	candsAfter := pool.SelectCandidates("tcp", "static-node.example.com", "443", "", []netip.Addr{static1, static2}, nil)
	require.Equal(t, []netip.Addr{static2}, candsAfter)
	require.Zero(t, base.cachedCalls.Load())
	require.Zero(t, base.uncachedCalls.Load())
}

func TestAddressFamilyFiltering(t *testing.T) {
	oldDisableIPv6 := DisableIPv6
	defer func() { DisableIPv6 = oldDisableIPv6 }()

	v4a := netip.MustParseAddr("10.50.0.1")
	v4b := netip.MustParseAddr("10.50.0.2")
	v6a := netip.MustParseAddr("2001:db8::1")
	v6b := netip.MustParseAddr("2001:db8::2")

	cfg := ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    1,
		SampleInterval: 5 * time.Millisecond,
		ProbeAttempts:  1,
		ProbeTimeout:   100 * time.Millisecond,
	}
	pool := NewProxyPoolResolver(nil, cfg)
	defer func() {
		pool.Close()
		pool.waitBackground()
	}()

	nopProbe := func(context.Context, string, netip.Addr, string) (net.Conn, error) {
		return &dummyConn{}, nil
	}

	DisableIPv6 = true
	resV4Only := pool.SelectCandidates("tcp", "dual.example.com", "443", "", []netip.Addr{v4a, v6a, v4b, v6b}, nopProbe)
	require.ElementsMatch(t, []netip.Addr{v4a, v4b}, resV4Only)

	resTCP4 := pool.SelectCandidates("tcp4", "dual.example.com", "443", "", nil, nopProbe)
	require.ElementsMatch(t, []netip.Addr{v4a, v4b}, resTCP4)

	resTCP6 := pool.SelectCandidates("tcp6", "dual.example.com", "443", "", nil, nopProbe)
	require.ElementsMatch(t, []netip.Addr{v6a, v6b}, resTCP6)

	pool.waitBackground()
	DisableIPv6 = false
	resDual := pool.SelectCandidates("tcp", "dual.example.com", "443", "", nil, nopProbe)
	require.ElementsMatch(t, []netip.Addr{v4a, v4b, v6a, v6b}, resDual)

	resUDP4 := pool.SelectCandidates("udp4", "dual.example.com", "443", "", nil, nopProbe)
	require.ElementsMatch(t, []netip.Addr{v4a, v4b}, resUDP4)

	resUDP6 := pool.SelectCandidates("udp6", "dual.example.com", "443", "", nil, nopProbe)
	require.ElementsMatch(t, []netip.Addr{v6a, v6b}, resUDP6)

	pool.waitBackground()
}

func TestFakeIPProtection(t *testing.T) {
	oldMapper := DefaultHostMapper
	oldDisableIPv6 := DisableIPv6
	DisableIPv6 = true
	DefaultHostMapper = &fakeEnhancer{prefix: netip.MustParsePrefix("198.18.0.0/16")}
	defer func() {
		DefaultHostMapper = oldMapper
		DisableIPv6 = oldDisableIPv6
	}()

	fake1 := netip.MustParseAddr("198.18.0.5")
	fake2 := netip.MustParseAddr("198.18.1.9")
	real1 := netip.MustParseAddr("1.1.1.1")
	real2 := netip.MustParseAddr("8.8.8.8")

	var probedFake atomic.Bool
	probeFn := func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
		if IsFakeIP(ip) {
			probedFake.Store(true)
		}
		return &dummyConn{}, nil
	}

	base := &fakeUncachedResolver{
		valid:       true,
		cachedIPs:   []netip.Addr{fake1, real1},
		rotatingIPs: [][]netip.Addr{{fake2, real2}},
	}

	pool := NewProxyPoolResolver(base, ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    2,
		SampleInterval: 5 * time.Millisecond,
		ProbeAttempts:  1,
		ProbeTimeout:   200 * time.Millisecond,
	})
	defer func() {
		pool.Close()
		pool.waitBackground()
	}()

	ips, err := pool.LookupIPv4(context.Background(), "fakeip-test.example.com")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{real1}, ips)

	cands := pool.SelectCandidates("tcp", "fakeip-test.example.com", "443", "", []netip.Addr{fake1, fake2, real1}, probeFn)
	pool.waitBackground()
	for _, ip := range cands {
		require.False(t, IsFakeIP(ip), "Fake-IP must never be returned")
	}

	pool.RecordDialSuccess("fakeip-test.example.com", "443", "", fake1, 1*time.Millisecond)
	pool.RecordDialFailure("fakeip-test.example.com", "443", "", fake2)

	candsAfter := pool.SelectCandidates("tcp", "fakeip-test.example.com", "443", "", nil, probeFn)
	require.ElementsMatch(t, []netip.Addr{real1, real2}, candsAfter)
	require.False(t, probedFake.Load(), "Fake-IP must never be probed")

	// Empty pool with only Fake-IP returned by DNS must return ErrIPNotFound.
	onlyFakeBase := &fakeUncachedResolver{
		valid:     true,
		cachedIPs: []netip.Addr{fake1},
	}
	pool2 := NewProxyPoolResolver(onlyFakeBase, ProxyIPPoolConfig{Enable: true, SampleCount: 1, SampleInterval: 5 * time.Millisecond})
	defer func() {
		pool2.Close()
		pool2.waitBackground()
	}()

	_, err = pool2.LookupIPv4(context.Background(), "only-fake.example.com")
	require.ErrorIs(t, err, ErrIPNotFound)
	pool2.waitBackground()
}

func TestProxyHostRegistryAndScopedIsolation(t *testing.T) {
	oldDisableIPv6 := DisableIPv6
	DisableIPv6 = true
	defer func() { DisableIPv6 = oldDisableIPv6 }()

	ip1 := netip.MustParseAddr("10.60.0.1")
	ip2 := netip.MustParseAddr("10.60.0.2")
	ipDead := netip.MustParseAddr("10.60.0.3")

	base := &fakeUncachedResolver{
		valid:     true,
		cachedIPs: []netip.Addr{ip1, ip2, ipDead},
	}

	pool := NewProxyPoolResolver(base, ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    1,
		SampleInterval: 5 * time.Millisecond,
		ProbeTimeout:   300 * time.Millisecond,
		ProbeAttempts:  2,
		BaseCooldown:   30 * time.Second,
	})
	defer func() {
		pool.Close()
		pool.waitBackground()
	}()

	// Proxy host registry normalization, additive behavior, literal IP exclusion, and survival across ClearCache.
	pool.RegisterProxyHosts([]string{"  Node1.Airport.COM. ", "1.2.3.4", "::1", ""})
	pool.RegisterProxyHosts([]string{"node2.airport.com"})
	require.True(t, pool.IsProxyHost("node1.airport.com"))
	require.True(t, pool.IsProxyHost("NODE1.AIRPORT.COM."))
	require.True(t, pool.IsProxyHost("node2.airport.com"))
	require.False(t, pool.IsProxyHost("baidu.com"))
	require.False(t, pool.IsProxyHost("1.2.3.4"))

	pool.ClearCache()
	require.True(t, pool.IsProxyHost("node1.airport.com"), "ClearCache must preserve registered proxy hosts")

	// Scoped probe isolation: WLAN reaches external proxy IPs, Ethernet is intranet-only (all fail).
	var wlanCalls, ethCalls atomic.Int32
	wlanProbe := func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
		wlanCalls.Add(1)
		switch ip {
		case ip1:
			time.Sleep(5 * time.Millisecond)
			return &dummyConn{}, nil
		case ip2:
			time.Sleep(35 * time.Millisecond)
			return &dummyConn{}, nil
		default:
			return nil, errors.New("dead node")
		}
	}
	ethProbe := func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
		ethCalls.Add(1)
		return nil, errors.New("intranet only: no route to host")
	}

	_ = pool.SelectCandidates("tcp", "node1.airport.com", "443", "WLAN", []netip.Addr{ip1, ip2, ipDead}, wlanProbe)
	_ = pool.SelectCandidates("tcp", "node1.airport.com", "443", "Ethernet", []netip.Addr{ip1, ip2, ipDead}, ethProbe)
	pool.waitBackground()

	require.Greater(t, wlanCalls.Load(), int32(0), "WLAN probe dialer should be invoked")
	require.Greater(t, ethCalls.Load(), int32(0), "Ethernet probe dialer should be invoked")

	// WLAN must remain completely healthy and ordered by RTT, unaffected by Ethernet failures!
	wlanCands := pool.SelectCandidates("tcp", "node1.airport.com", "443", "WLAN", nil, wlanProbe)
	require.Equal(t, []netip.Addr{ip1, ip2}, wlanCands)

	// LookupIPv4 aggregate health must keep ip1 & ip2 (healthy on WLAN) and exclude ipDead (dead on all scopes).
	lookupCands, err := pool.LookupIPv4(context.Background(), "node1.airport.com")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{ip1, ip2}, lookupCands)
}

func TestPoolMaxSizeEvictionAndClearCacheHook(t *testing.T) {
	oldDefault := DefaultResolver
	oldProxy := ProxyServerHostResolver
	oldSystem := SystemResolver
	oldDisableIPv6 := DisableIPv6
	DisableIPv6 = true
	defer func() {
		DefaultResolver = oldDefault
		ProxyServerHostResolver = oldProxy
		SystemResolver = oldSystem
		DisableIPv6 = oldDisableIPv6
	}()

	base := &fakeUncachedResolver{valid: true}
	pool := NewProxyPoolResolver(base, ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    1,
		SampleInterval: 5 * time.Millisecond,
		MinPoolSize:    2,
		MaxPoolSize:    3,
		IPTTL:          1 * time.Minute,
		BaseCooldown:   30 * time.Second,
	})
	defer func() {
		pool.Close()
		pool.waitBackground()
	}()

	ip1 := netip.MustParseAddr("10.70.0.1")
	ip2 := netip.MustParseAddr("10.70.0.2")
	ip3 := netip.MustParseAddr("10.70.0.3")
	ip4 := netip.MustParseAddr("10.70.0.4")

	// Mark ip1 as failed so when ip4 arrives and exceeds MaxPoolSize=3, worst entry ip1 is evicted!
	pool.RecordDialSuccess("evict.example.com", "443", "", ip2, 10*time.Millisecond)
	pool.RecordDialSuccess("evict.example.com", "443", "", ip3, 20*time.Millisecond)
	pool.RecordDialFailure("evict.example.com", "443", "", ip1)

	now := time.Now()
	pool.mu.Lock()
	dp := pool.getOrCreateDomainLocked("evict.example.com")
	pool.mergeIPsLocked(dp, []netip.Addr{ip1, ip2, ip3, ip4}, now)
	require.Len(t, dp.ips, 3)
	_, hasIP1 := dp.ips[ip1]
	require.False(t, hasIP1, "worst cooled-down IP should be evicted when pool exceeds MaxPoolSize")

	// Simulate IPTTL expiration for ip2 while ip3/ip4 are fresh -> ip2 evicted; if ALL are stale, keep them.
	dp.ips[ip2].lastSeen = now.Add(-2 * time.Minute)
	pool.evictStaleAndExcessLocked(dp, now)
	_, hasIP2 := dp.ips[ip2]
	require.False(t, hasIP2, "stale IP older than IPTTL should be evicted when fresh IPs exist")
	require.Len(t, dp.ips, 2)

	// When all remaining entries are stale, keep them rather than emptying the pool.
	for _, entry := range dp.ips {
		entry.lastSeen = now.Add(-5 * time.Minute)
	}
	pool.evictStaleAndExcessLocked(dp, now)
	require.Len(t, dp.ips, 2, "stale IPs should be retained when no fresh IPs exist")
	pool.mu.Unlock()

	// Verify package-level resolver.ClearCache() clears ProxyServerHostResolver too.
	DefaultResolver = nil
	SystemResolver = nil
	ProxyServerHostResolver = pool

	ClearCache()
	require.Eventually(t, func() bool {
		pool.mu.RLock()
		n := len(pool.domains)
		pool.mu.RUnlock()
		return n == 0 && base.clearCacheCalls.Load() >= 1
	}, 2*time.Second, 10*time.Millisecond)
}

func TestCloseTerminatesBackgroundGoroutinesCleanly(t *testing.T) {
	oldDisableIPv6 := DisableIPv6
	DisableIPv6 = true
	defer func() { DisableIPv6 = oldDisableIPv6 }()

	// Baseline goroutine count.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	blockingProbe := func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	base := &fakeUncachedResolver{
		valid:     true,
		cachedIPs: []netip.Addr{netip.MustParseAddr("10.80.0.1"), netip.MustParseAddr("10.80.0.2")},
	}

	pool := NewProxyPoolResolver(base, ProxyIPPoolConfig{
		Enable:         true,
		SampleCount:    10,
		SampleInterval: 10 * time.Second,
		ProbeTimeout:   10 * time.Second,
		ProbeAttempts:  3,
	})

	_ = pool.SelectCandidates("tcp", "leak-check.example.com", "443", "", base.cachedIPs, blockingProbe)
	time.Sleep(30 * time.Millisecond)

	// Close must be idempotent and terminate all background samplers/probers promptly.
	done := make(chan struct{})
	go func() {
		pool.Close()
		pool.Close()
		pool.waitBackground()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Close() did not terminate background goroutines promptly")
	}

	// Subsequent triggers after Close must not spawn any new goroutines.
	pool.TriggerRefresh("leak-check.example.com", "443", "", blockingProbe)
	pool.waitBackground()

	require.Eventually(t, func() bool {
		runtime.GC()
		return runtime.NumGoroutine() <= baseGoroutines+2
	}, 2*time.Second, 20*time.Millisecond, "goroutine leak detected after Close()")
}
