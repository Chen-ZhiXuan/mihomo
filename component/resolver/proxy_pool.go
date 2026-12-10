package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/log"

	"github.com/miekg/dns"
)

const (
	proxyPoolEWMAAlpha          = 0.3
	proxyPoolResampleInterval   = 2 * time.Minute
	proxyPoolReprobeInterval    = 2 * time.Minute
	proxyPoolMinPoolRetryDelay  = 30 * time.Second
	proxyPoolLossPenalty        = 500 * time.Millisecond
	proxyPoolMaxProbeConcurrent = 8
	proxyPoolMaxTargetsPerHost  = 32
)

// UncachedResolver is an optional interface implemented by resolvers capable of
// bypassing their response cache to collect rotating DNS records.
type UncachedResolver interface {
	LookupIPUncached(ctx context.Context, host string) ([]netip.Addr, error)
	LookupIPv4Uncached(ctx context.Context, host string) ([]netip.Addr, error)
	LookupIPv6Uncached(ctx context.Context, host string) ([]netip.Addr, error)
}

// ProxyIPPoolConfig configures proxy server IP pooling, active probing,
// circuit-breaker cooldowns, and concurrent dial racing.
type ProxyIPPoolConfig struct {
	Enable           bool
	SampleCount      int
	SampleInterval   time.Duration
	MinPoolSize      int
	MaxPoolSize      int
	IPTTL            time.Duration
	ProbeTimeout     time.Duration
	ProbeAttempts    int
	BaseCooldown     time.Duration
	MaxCooldown      time.Duration
	RaceCount        int
	RaceStaggerDelay time.Duration
}

// ProxyProbeDialFunc dials a specific resolved IP and port for active TCP health probing.
type ProxyProbeDialFunc func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error)

var proxyProbeDialer atomic.Pointer[ProxyProbeDialFunc]

// DefaultProxyIPPoolConfig returns the default proxy server IP pool configuration.
func DefaultProxyIPPoolConfig() ProxyIPPoolConfig {
	return ProxyIPPoolConfig{
		Enable:           true,
		SampleCount:      8,
		SampleInterval:   1000 * time.Millisecond,
		MinPoolSize:      2,
		MaxPoolSize:      16,
		IPTTL:            30 * time.Minute,
		ProbeTimeout:     2 * time.Second,
		ProbeAttempts:    3,
		BaseCooldown:     30 * time.Second,
		MaxCooldown:      5 * time.Minute,
		RaceCount:        3,
		RaceStaggerDelay: 0,
	}
}

// NormalizeProxyIPPoolConfig fills non-positive numeric fields with defaults,
// preserves Enable as provided, and preserves RaceStaggerDelay == 0 (clamping negative to 0).
func NormalizeProxyIPPoolConfig(cfg ProxyIPPoolConfig) ProxyIPPoolConfig {
	def := DefaultProxyIPPoolConfig()

	if cfg.SampleCount <= 0 {
		cfg.SampleCount = def.SampleCount
	}
	if cfg.SampleInterval <= 0 {
		cfg.SampleInterval = def.SampleInterval
	}
	if cfg.MinPoolSize <= 0 {
		cfg.MinPoolSize = def.MinPoolSize
	}
	if cfg.MaxPoolSize <= 0 {
		cfg.MaxPoolSize = def.MaxPoolSize
	}
	if cfg.MaxPoolSize < cfg.MinPoolSize {
		cfg.MaxPoolSize = cfg.MinPoolSize
	}
	if cfg.IPTTL <= 0 {
		cfg.IPTTL = def.IPTTL
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = def.ProbeTimeout
	}
	if cfg.ProbeAttempts <= 0 {
		cfg.ProbeAttempts = def.ProbeAttempts
	}
	if cfg.BaseCooldown <= 0 {
		cfg.BaseCooldown = def.BaseCooldown
	}
	if cfg.MaxCooldown <= 0 {
		cfg.MaxCooldown = def.MaxCooldown
	}
	if cfg.MaxCooldown < cfg.BaseCooldown {
		cfg.MaxCooldown = cfg.BaseCooldown
	}
	if cfg.RaceCount <= 0 {
		cfg.RaceCount = def.RaceCount
	}
	if cfg.RaceStaggerDelay < 0 {
		cfg.RaceStaggerDelay = 0
	}

	return cfg
}

// SetProxyProbeDialer registers the default active TCP probe dialer used when no
// per-scope probe dialer is supplied. Safe for concurrent use.
func SetProxyProbeDialer(fn ProxyProbeDialFunc) {
	if fn == nil {
		proxyProbeDialer.Store(nil)
		return
	}
	fnCopy := fn
	proxyProbeDialer.Store(&fnCopy)
}

func getDefaultProxyProbeDialer() ProxyProbeDialFunc {
	if ptr := proxyProbeDialer.Load(); ptr != nil && *ptr != nil {
		return *ptr
	}
	return defaultProxyProbeDial
}

func defaultProxyProbeDial(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
}

type proxyPoolConn struct {
	net.Conn
	pool            *ProxyPoolResolver
	host            string
	port            string
	scope           string
	ip              netip.Addr
	dialedAt        time.Time
	reported        atomic.Bool
	handshakeFailed atomic.Bool
}

var (
	_ net.Conn             = (*proxyPoolConn)(nil)
	_ N.WithUpstream       = (*proxyPoolConn)(nil)
	_ N.ReaderWithUpstream = (*proxyPoolConn)(nil)
	_ N.WriterWithUpstream = (*proxyPoolConn)(nil)
)

func (c *proxyPoolConn) Upstream() any {
	return c.Conn
}

func (c *proxyPoolConn) NetConn() net.Conn {
	return c.Conn
}

func (c *proxyPoolConn) ReaderReplaceable() bool {
	return true
}

func (c *proxyPoolConn) WriterReplaceable() bool {
	return true
}

// TrackProxyConn wraps conn with metadata about the pooled proxy IP that won TCP dial
// so upper TLS/REALITY handshake layers can report wire-level handshake outcomes back
// to pool while preserving Upstream/NetConn/ReaderReplaceable/WriterReplaceable unwrapping.
func TrackProxyConn(conn net.Conn, pool *ProxyPoolResolver, host, port, scope string, ip netip.Addr, dialedAt time.Time) net.Conn {
	if conn == nil || pool == nil || !pool.Enabled() || !ip.IsValid() {
		return conn
	}
	return &proxyPoolConn{
		Conn:     conn,
		pool:     pool,
		host:     host,
		port:     port,
		scope:    scope,
		ip:       ip.Unmap(),
		dialedAt: dialedAt,
	}
}

// ReportProxyHandshakeResult reports the outcome of a wire-level TLS/REALITY handshake
// on conn back to the originating ProxyPoolResolver at most once per connection.
func ReportProxyHandshakeResult(ctx context.Context, conn net.Conn, err error) {
	if conn == nil {
		return
	}
	pc, ok := N.FindUpstream[*proxyPoolConn](conn, nil)
	if !ok || pc == nil || pc.pool == nil {
		return
	}
	if !pc.reported.CompareAndSwap(false, true) {
		return
	}
	if err == nil {
		pc.pool.RecordHandshakeSuccess(pc.host, pc.port, pc.scope, pc.ip)
		return
	}
	if shouldPenalizeHandshakeError(ctx, err) {
		pc.handshakeFailed.Store(true)
		pc.pool.RecordHandshakeFailure(pc.host, pc.port, pc.scope, pc.ip, pc.dialedAt, err)
	}
}

func shouldPenalizeHandshakeError(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	return true
}

// ProxyConnHandshakeFailed reports whether conn wraps a tracked proxy pool connection
// that recorded a penalizable wire-level handshake failure.
func ProxyConnHandshakeFailed(conn net.Conn) bool {
	if conn == nil {
		return false
	}
	pc, ok := N.FindUpstream[*proxyPoolConn](conn, nil)
	return ok && pc != nil && pc.handshakeFailed.Load()
}

type lookupFamily uint8

const (
	lookupFamilyAny lookupFamily = iota
	lookupFamilyV4
	lookupFamilyV6
)

type targetKey struct {
	port  string
	scope string
}

type ipEntry struct {
	addr      netip.Addr
	firstSeen time.Time
	lastSeen  time.Time
}

type ipHealth struct {
	ewmaRTT                time.Duration
	failCount              int
	cooldownUntil          time.Time
	lastProbe              time.Time
	probed                 bool
	successCount           int
	lastSuccess            time.Time
	lastLossRate           float64
	handshakeFailCount     int
	handshakeCooldownUntil time.Time
	lastHandshakeFail      time.Time
}

type targetState struct {
	key          targetKey
	health       map[netip.Addr]*ipHealth
	probeFn      ProxyProbeDialFunc
	probing      bool
	pendingProbe map[netip.Addr]struct{}
	pendingAll   bool
	lastProbe    time.Time
}

type domainPool struct {
	domain          string
	ips             map[netip.Addr]*ipEntry
	targets         map[targetKey]*targetState
	sampling        bool
	sampled         bool
	lastSample      time.Time
	refreshProbeAll bool
}

// ProxyPoolResolver wraps a base Resolver for proxy server hostnames, maintaining
// a multi-sampled IP pool, active TCP health probing, and passive circuit-breaker state.
type ProxyPoolResolver struct {
	base Resolver
	cfg  ProxyIPPoolConfig

	ctx    context.Context
	cancel context.CancelFunc

	mu         sync.RWMutex
	closed     bool
	domains    map[string]*domainPool
	proxyHosts map[string]struct{}

	wg sync.WaitGroup
}

var _ Resolver = (*ProxyPoolResolver)(nil)

// NewProxyPoolResolver creates a new ProxyPoolResolver wrapping base with normalized cfg.
func NewProxyPoolResolver(base Resolver, cfg ProxyIPPoolConfig) *ProxyPoolResolver {
	cfg = NormalizeProxyIPPoolConfig(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	return &ProxyPoolResolver{
		base:       base,
		cfg:        cfg,
		ctx:        ctx,
		cancel:     cancel,
		domains:    make(map[string]*domainPool),
		proxyHosts: make(map[string]struct{}),
	}
}

// Close cancels the lifecycle context so all background sampling and probing goroutines
// terminate cleanly. It is safe to call multiple times or on a nil receiver.
func (p *ProxyPoolResolver) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.cancel()
	p.mu.Unlock()
}

// waitBackground waits for all background goroutines to finish (used in tests).
func (p *ProxyPoolResolver) waitBackground() {
	if p == nil {
		return
	}
	p.wg.Wait()
}

// Config returns the normalized ProxyIPPoolConfig.
func (p *ProxyPoolResolver) Config() ProxyIPPoolConfig {
	if p == nil {
		return ProxyIPPoolConfig{}
	}
	return p.cfg
}

// Enabled reports whether the proxy IP pool is enabled.
func (p *ProxyPoolResolver) Enabled() bool {
	return p != nil && p.cfg.Enable
}

// RegisterProxyHosts records known proxy server hostnames so dials routed via
// dialer-proxy (e.g. DirectHostResolver) can still be identified as proxy hosts.
func (p *ProxyPoolResolver) RegisterProxyHosts(hosts []string) {
	if p == nil || len(hosts) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, host := range hosts {
		if _, isIP := parseLiteralIP(host); isIP {
			continue
		}
		domain := normalizeDomain(host)
		if domain == "" {
			continue
		}
		p.proxyHosts[domain] = struct{}{}
	}
}

// IsProxyHost reports whether host matches a registered proxy server domain.
func (p *ProxyPoolResolver) IsProxyHost(host string) bool {
	if p == nil {
		return false
	}
	if _, isIP := parseLiteralIP(host); isIP {
		return false
	}
	domain := normalizeDomain(host)
	if domain == "" {
		return false
	}
	p.mu.RLock()
	_, ok := p.proxyHosts[domain]
	p.mu.RUnlock()
	return ok
}

// Invalid follows Mihomo's convention where Invalid() returns true when the resolver is active/valid.
func (p *ProxyPoolResolver) Invalid() bool {
	return p != nil && (p.cfg.Enable || (p.base != nil && p.base.Invalid()))
}

// ClearCache clears all accumulated domain IP pools and forwards ClearCache to the base resolver.
func (p *ProxyPoolResolver) ClearCache() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.domains = make(map[string]*domainPool)
	p.mu.Unlock()
	if p.base != nil {
		p.base.ClearCache()
	}
}

// ResetConnection forwards ResetConnection to the base resolver.
func (p *ProxyPoolResolver) ResetConnection() {
	if p == nil {
		return
	}
	if p.base != nil {
		p.base.ResetConnection()
	}
}

// ResolveECH delegates ECH resolution to the underlying resolver.
func (p *ProxyPoolResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	base := p.baseResolver()
	if base == nil {
		return nil, ErrIPNotFound
	}
	return base.ResolveECH(ctx, host)
}

// ExchangeContext delegates raw DNS exchange to the underlying resolver.
func (p *ProxyPoolResolver) ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	base := p.baseResolver()
	if base == nil {
		return nil, ErrIPNotFound
	}
	return base.ExchangeContext(ctx, m)
}

// LookupIP resolves host and returns healthy pooled IPs ranked by aggregate health.
func (p *ProxyPoolResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return p.lookupWithFamily(ctx, host, lookupFamilyAny)
}

// LookupIPv4 resolves host for IPv4 addresses and returns healthy pooled IPv4s ranked by aggregate health.
func (p *ProxyPoolResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return p.lookupWithFamily(ctx, host, lookupFamilyV4)
}

// LookupIPv6 resolves host for IPv6 addresses and returns healthy pooled IPv6s ranked by aggregate health.
func (p *ProxyPoolResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	return p.lookupWithFamily(ctx, host, lookupFamilyV6)
}

func (p *ProxyPoolResolver) baseResolver() Resolver {
	if p == nil {
		return SystemResolver
	}
	if p.base != nil && p.base.Invalid() {
		return p.base
	}
	if SystemResolver != nil {
		return SystemResolver
	}
	return p.base
}

func (p *ProxyPoolResolver) lookupWithFamily(ctx context.Context, host string, family lookupFamily) ([]netip.Addr, error) {
	if ip, ok := parseLiteralIP(host); ok {
		switch family {
		case lookupFamilyV4:
			if ip.Is4() {
				return []netip.Addr{ip}, nil
			}
			return []netip.Addr{}, ErrIPVersion
		case lookupFamilyV6:
			if ip.Is6() {
				return []netip.Addr{ip}, nil
			}
			return nil, ErrIPVersion
		default:
			return []netip.Addr{ip}, nil
		}
	}

	if !p.Enabled() {
		base := p.baseResolver()
		if base == nil {
			return nil, ErrIPNotFound
		}
		return lookupFromBase(ctx, base, host, family)
	}

	domain := normalizeDomain(host)
	if domain == "" {
		base := p.baseResolver()
		if base == nil {
			return nil, ErrIPNotFound
		}
		return lookupFromBase(ctx, base, host, family)
	}

	// Respect static DefaultHosts entries without triggering DNS sampling or merging pool IPs.
	if node, inStatic := searchStaticHosts(host, domain); inStatic {
		staticIPs := filterByLookupFamily(sanitizeIPs(node.IPs), family)
		if len(staticIPs) > 0 {
			p.mu.RLock()
			dp := p.domains[domain]
			ranked, _ := p.rankAggregateIPs(dp, staticIPs, time.Now())
			p.mu.RUnlock()
			return ranked, nil
		}
		base := p.baseResolver()
		if base == nil {
			return nil, ErrIPNotFound
		}
		ips, err := lookupFromBase(ctx, base, host, family)
		if err != nil {
			return nil, err
		}
		ips = filterByLookupFamily(sanitizeIPs(ips), family)
		if len(ips) == 0 {
			return nil, ErrIPNotFound
		}
		return ips, nil
	}

	var baseIPs []netip.Addr
	var baseErr error
	if base := p.baseResolver(); base != nil {
		baseIPs, baseErr = lookupFromBase(ctx, base, host, family)
	} else {
		baseErr = ErrIPNotFound
	}

	validBaseIPs := sanitizeIPs(baseIPs)
	now := time.Now()

	p.mu.Lock()
	dp := p.getOrCreateDomainLocked(domain)
	if len(validBaseIPs) > 0 {
		p.mergeIPsLocked(dp, validBaseIPs, now)
	}

	candidates := collectDomainIPsLocked(dp, family)
	ranked, allUnhealthy := p.rankAggregateIPs(dp, candidates, now)

	// Trigger background multi-sample if needed.
	if len(candidates) > 0 || baseErr == nil {
		if allUnhealthy {
			dp.refreshProbeAll = true
			p.startSampleLocked(dp)
		} else if p.shouldSampleLocked(dp, now) {
			p.startSampleLocked(dp)
		}
	}
	p.mu.Unlock()

	if len(ranked) > 0 {
		return ranked, nil
	}
	if baseErr != nil {
		return nil, baseErr
	}
	return nil, ErrIPNotFound
}

// SelectCandidates merges resolvedIPs into the domain pool (unless host is in static DefaultHosts),
// filters by address family and Fake-IP rules, ranks healthy candidates ahead of degraded ones,
// excludes cooled-down IPs when healthy candidates exist, and triggers background sampling/probing.
func (p *ProxyPoolResolver) SelectCandidates(network, host, port, scope string, resolvedIPs []netip.Addr, probeFn ProxyProbeDialFunc) []netip.Addr {
	primary, backup := p.SelectCandidateWaves(network, host, port, scope, resolvedIPs, probeFn)
	if len(backup) == 0 {
		return primary
	}
	out := make([]netip.Addr, 0, len(primary)+len(backup))
	out = append(out, primary...)
	out = append(out, backup...)
	return out
}

// SelectCandidateWaves merges resolvedIPs into the domain pool (unless host is in static DefaultHosts),
// filters by address family and Fake-IP rules, partitions healthy candidates into primary (Tier 0/1)
// and backup (Tier 2 degraded) waves, excludes cooled-down IPs when healthy candidates exist, and
// triggers background sampling/probing. When no primary IPs exist, backup IPs are promoted to primary.
func (p *ProxyPoolResolver) SelectCandidateWaves(network, host, port, scope string, resolvedIPs []netip.Addr, probeFn ProxyProbeDialFunc) (primary, backup []netip.Addr) {
	cleanedResolved := filterByNetworkFamily(sanitizeIPs(resolvedIPs), network)

	if p == nil || !p.cfg.Enable {
		return cleanedResolved, nil
	}
	if _, isIP := parseLiteralIP(host); isIP {
		return cleanedResolved, nil
	}
	domain := normalizeDomain(host)
	if domain == "" {
		return cleanedResolved, nil
	}

	now := time.Now()

	// Static DefaultHosts priority: do NOT merge DNS pool IPs or trigger DNS sampling;
	// only rank/filter the passed resolvedIPs using (host, port, scope, ip) health state.
	if _, inStatic := searchStaticHosts(host, domain); inStatic {
		if len(cleanedResolved) == 0 {
			return nil, nil
		}
		p.mu.RLock()
		var ts *targetState
		if dp := p.domains[domain]; dp != nil {
			ts = dp.targets[targetKey{port: port, scope: scope}]
		}
		primary, backup, _ = p.rankTargetIPWaves(nil, ts, cleanedResolved, now)
		p.mu.RUnlock()
		return primary, backup
	}

	// Merge all usable (non-Fake-IP) resolvedIPs regardless of address family so the pool
	// retains dual-stack discoveries, then filter candidates by network family.
	usableResolved := sanitizeIPs(resolvedIPs)

	p.mu.Lock()
	dp := p.getOrCreateDomainLocked(domain)
	added := p.mergeIPsLocked(dp, usableResolved, now)

	var ts *targetState
	if port != "" {
		ts = dp.getOrCreateTarget(port, scope, probeFn)
	}

	// Build candidate set from pool + cleanedResolved (in case resolvedIPs exceeded MaxPoolSize).
	candSet := make(map[netip.Addr]struct{}, len(dp.ips)+len(cleanedResolved))
	candidates := make([]netip.Addr, 0, len(dp.ips)+len(cleanedResolved))
	for ip := range dp.ips {
		if isUsablePoolIP(ip) && matchesNetworkFamily(network, ip) {
			candSet[ip] = struct{}{}
			candidates = append(candidates, ip)
		}
	}
	for _, ip := range cleanedResolved {
		if _, exists := candSet[ip]; !exists {
			candSet[ip] = struct{}{}
			candidates = append(candidates, ip)
		}
	}

	var allUnhealthy bool
	primary, backup, allUnhealthy = p.rankTargetIPWaves(dp, ts, candidates, now)

	if allUnhealthy && len(candidates) > 0 {
		// All candidates are in cooldown: trigger immediate background refresh + full re-probe.
		dp.refreshProbeAll = true
		p.startSampleLocked(dp)
	} else {
		if p.shouldSampleLocked(dp, now) {
			p.startSampleLocked(dp)
		}
		if ts != nil && len(dp.ips) > 0 {
			if ts.lastProbe.IsZero() || now.Sub(ts.lastProbe) >= proxyPoolReprobeInterval {
				p.startProbeLocked(dp, ts, nil, true)
			} else if len(added) > 0 {
				p.startProbeLocked(dp, ts, added, false)
			} else if unprobed := collectUnprobedIPsLocked(dp, ts); len(unprobed) > 0 {
				p.startProbeLocked(dp, ts, unprobed, false)
			}
		}
	}
	p.mu.Unlock()

	return primary, backup
}

// RecordDialSuccess records a successful TCP dial to (host, port, scope, ip),
// resetting TCP failure/cooldown state and updating EWMA RTT without altering handshake health.
func (p *ProxyPoolResolver) RecordDialSuccess(host, port, scope string, ip netip.Addr, rtt time.Duration) {
	if p == nil || !p.cfg.Enable {
		return
	}
	if _, isIP := parseLiteralIP(host); isIP {
		return
	}
	ip = ip.Unmap()
	if !isUsablePoolIP(ip) {
		return
	}
	domain := normalizeDomain(host)
	if domain == "" {
		return
	}

	_, inStatic := searchStaticHosts(host, domain)
	now := time.Now()
	if rtt < time.Microsecond {
		rtt = time.Microsecond
	}

	p.mu.Lock()
	dp := p.getOrCreateDomainLocked(domain)
	if !inStatic {
		p.mergeIPsLocked(dp, []netip.Addr{ip}, now)
	}
	ts := dp.getOrCreateTarget(port, scope, nil)
	h := ts.getOrCreateHealth(ip)
	h.failCount = 0
	h.cooldownUntil = time.Time{}
	h.lastLossRate = 0
	h.probed = true
	h.successCount++
	h.lastSuccess = now
	h.ewmaRTT = updateEWMA(h.ewmaRTT, rtt)
	p.mu.Unlock()
}

// RecordDialFailure records a failed TCP dial to (host, port, scope, ip),
// applying exponential-backoff cooldown and triggering background refresh if no healthy IPs remain.
func (p *ProxyPoolResolver) RecordDialFailure(host, port, scope string, ip netip.Addr) {
	if p == nil || !p.cfg.Enable {
		return
	}
	if _, isIP := parseLiteralIP(host); isIP {
		return
	}
	ip = ip.Unmap()
	if !isUsablePoolIP(ip) {
		return
	}
	domain := normalizeDomain(host)
	if domain == "" {
		return
	}

	_, inStatic := searchStaticHosts(host, domain)
	now := time.Now()

	p.mu.Lock()
	dp := p.getOrCreateDomainLocked(domain)
	ts := dp.getOrCreateTarget(port, scope, nil)
	h := ts.getOrCreateHealth(ip)
	h.failCount++
	h.probed = true
	cooldown := p.calcCooldown(h.failCount)
	h.cooldownUntil = now.Add(cooldown)
	failCount := h.failCount

	noHealthy := !hasHealthyTargetIPLocked(dp, ts, now)
	if noHealthy && !inStatic {
		dp.refreshProbeAll = true
		p.startSampleLocked(dp)
	}
	p.mu.Unlock()

	log.Infoln("[ProxyIPPool] %s IP %s dial failed (fail=%d, cooldown=%s)", formatTargetLabel(domain, port, scope), ip, failCount, formatDuration(cooldown))
}

// RecordHandshakeSuccess records a successful wire-level TLS/REALITY handshake to
// (host, port, scope, ip), clearing any handshake failure/cooldown penalty.
func (p *ProxyPoolResolver) RecordHandshakeSuccess(host, port, scope string, ip netip.Addr) {
	if p == nil || !p.cfg.Enable {
		return
	}
	if _, isIP := parseLiteralIP(host); isIP {
		return
	}
	ip = ip.Unmap()
	if !isUsablePoolIP(ip) {
		return
	}
	domain := normalizeDomain(host)
	if domain == "" {
		return
	}

	_, inStatic := searchStaticHosts(host, domain)
	now := time.Now()

	p.mu.Lock()
	dp := p.getOrCreateDomainLocked(domain)
	if !inStatic {
		p.mergeIPsLocked(dp, []netip.Addr{ip}, now)
	}
	ts := dp.getOrCreateTarget(port, scope, nil)
	h := ts.getOrCreateHealth(ip)
	h.handshakeFailCount = 0
	h.handshakeCooldownUntil = time.Time{}
	h.lastHandshakeFail = time.Time{}
	h.probed = true
	h.lastSuccess = now
	p.mu.Unlock()
}

// RecordHandshakeFailure records a failed wire-level TLS/REALITY handshake to
// (host, port, scope, ip), coalescing in-flight connections dialed before the previous
// handshake failure, applying exponential-backoff handshake cooldown, and triggering
// background refresh if no healthy IPs remain.
func (p *ProxyPoolResolver) RecordHandshakeFailure(host, port, scope string, ip netip.Addr, dialedAt time.Time, err error) {
	if p == nil || !p.cfg.Enable {
		return
	}
	if _, isIP := parseLiteralIP(host); isIP {
		return
	}
	ip = ip.Unmap()
	if !isUsablePoolIP(ip) {
		return
	}
	domain := normalizeDomain(host)
	if domain == "" {
		return
	}

	_, inStatic := searchStaticHosts(host, domain)
	now := time.Now()

	p.mu.Lock()
	dp := p.getOrCreateDomainLocked(domain)
	ts := dp.getOrCreateTarget(port, scope, nil)
	h := ts.getOrCreateHealth(ip)

	if !h.lastHandshakeFail.IsZero() && !dialedAt.IsZero() && dialedAt.Before(h.lastHandshakeFail) {
		h.probed = true
		minFail := h.handshakeFailCount
		if minFail < 1 {
			minFail = 1
		}
		if !now.Before(h.handshakeCooldownUntil) {
			h.handshakeCooldownUntil = now.Add(p.calcCooldown(minFail))
		}
		rem := h.handshakeCooldownUntil.Sub(now)
		if rem < 0 {
			rem = 0
		}
		failCount := h.handshakeFailCount
		noHealthy := !hasHealthyTargetIPLocked(dp, ts, now)
		if noHealthy && !inStatic {
			dp.refreshProbeAll = true
			p.startSampleLocked(dp)
		}
		p.mu.Unlock()

		log.Debugln("[ProxyIPPool] %s IP %s handshake failed (coalesced): %v (hs_fail=%d, cooldown=%s)",
			formatTargetLabel(domain, port, scope), ip, err, failCount, formatDuration(rem))
		return
	}

	h.handshakeFailCount++
	h.probed = true
	cooldown := p.calcCooldown(h.handshakeFailCount)
	h.handshakeCooldownUntil = now.Add(cooldown)
	h.lastHandshakeFail = now
	failCount := h.handshakeFailCount

	noHealthy := !hasHealthyTargetIPLocked(dp, ts, now)
	if noHealthy && !inStatic {
		dp.refreshProbeAll = true
		p.startSampleLocked(dp)
	}
	p.mu.Unlock()

	log.Infoln("[ProxyIPPool] %s IP %s handshake failed: %v (hs_fail=%d, cooldown=%s)",
		formatTargetLabel(domain, port, scope), ip, err, failCount, formatDuration(cooldown))
}

// TriggerRefresh initiates a background multi-sample DNS refresh and active TCP probe
// for (host, port, scope), deduplicated per domain/target.
func (p *ProxyPoolResolver) TriggerRefresh(host, port, scope string, probeFn ProxyProbeDialFunc) {
	if p == nil || !p.cfg.Enable {
		return
	}
	if _, isIP := parseLiteralIP(host); isIP {
		return
	}
	domain := normalizeDomain(host)
	if domain == "" {
		return
	}
	if _, inStatic := searchStaticHosts(host, domain); inStatic {
		return
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	dp := p.getOrCreateDomainLocked(domain)
	if port != "" {
		dp.getOrCreateTarget(port, scope, probeFn)
	}
	dp.refreshProbeAll = true
	p.startSampleLocked(dp)
	p.mu.Unlock()
}

func (p *ProxyPoolResolver) shouldSampleLocked(dp *domainPool, now time.Time) bool {
	if dp.sampling {
		return false
	}
	if !dp.sampled {
		return true
	}
	elapsed := now.Sub(dp.lastSample)
	if elapsed >= proxyPoolResampleInterval {
		return true
	}
	if len(dp.ips) < p.cfg.MinPoolSize && elapsed >= p.minPoolRetryInterval() {
		return true
	}
	return false
}

func (p *ProxyPoolResolver) minPoolRetryInterval() time.Duration {
	d := proxyPoolMinPoolRetryDelay
	if p.cfg.IPTTL > 0 && p.cfg.IPTTL/2 < d {
		d = p.cfg.IPTTL / 2
	}
	if d <= 0 {
		d = time.Second
	}
	return d
}

func (p *ProxyPoolResolver) startSampleLocked(dp *domainPool) {
	if p.closed || dp.sampling {
		return
	}
	dp.sampling = true
	p.wg.Add(1)
	go p.sampleDomain(dp)
}

func (p *ProxyPoolResolver) sampleDomain(dp *domainPool) {
	defer p.wg.Done()

	sampleCount := p.cfg.SampleCount
	sampleInterval := p.cfg.SampleInterval
	succeededQueries := 0
	totalAdded := 0

	defer func() {
		var allIPs []netip.Addr
		p.mu.Lock()
		dp.sampling = false
		dp.sampled = true
		dp.lastSample = time.Now()
		probeAll := dp.refreshProbeAll
		dp.refreshProbeAll = false

		active := !p.closed && p.domains[dp.domain] == dp
		if active && len(dp.ips) > 0 {
			allIPs = make([]netip.Addr, 0, len(dp.ips))
			for ip := range dp.ips {
				allIPs = append(allIPs, ip)
			}
			for _, ts := range dp.targets {
				if probeAll {
					p.startProbeLocked(dp, ts, nil, true)
				} else if ts.lastProbe.IsZero() && !ts.probing {
					p.startProbeLocked(dp, ts, nil, true)
				} else if !ts.probing {
					if unprobed := collectUnprobedIPsLocked(dp, ts); len(unprobed) > 0 {
						p.startProbeLocked(dp, ts, unprobed, false)
					}
				}
			}
		}
		p.mu.Unlock()

		if active && p.ctx.Err() == nil && succeededQueries > 0 {
			sortIPs(allIPs)
			if totalAdded > 0 {
				log.Infoln("[ProxyIPPool] %s sampled %d/%d queries, discovered +%d IP(s), pool=%d [%s]",
					dp.domain, succeededQueries, sampleCount, totalAdded, len(allIPs), formatIPList(allIPs))
			} else {
				log.Debugln("[ProxyIPPool] %s sampled %d/%d queries, pool unchanged (%d IPs)",
					dp.domain, succeededQueries, sampleCount, len(allIPs))
			}
		}
	}()

	if p.baseResolver() == nil {
		return
	}

	for i := 0; i < sampleCount; i++ {
		if i > 0 {
			timer := time.NewTimer(sampleInterval)
			select {
			case <-p.ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			case <-timer.C:
			}
		}

		if p.ctx.Err() != nil {
			return
		}

		qCtx, cancel := context.WithTimeout(p.ctx, DefaultDNSTimeout)
		ips, err := p.lookupUncached(qCtx, dp.domain)
		cancel()

		if p.ctx.Err() != nil {
			return
		}
		if err != nil {
			continue
		}
		succeededQueries++

		validIPs := sanitizeIPs(ips)
		if len(validIPs) == 0 {
			continue
		}

		now := time.Now()
		p.mu.Lock()
		if p.closed || p.domains[dp.domain] != dp {
			p.mu.Unlock()
			return
		}
		added := p.mergeIPsLocked(dp, validIPs, now)
		if len(added) > 0 {
			totalAdded += len(added)
			// Incrementally probe newly discovered IPs immediately without waiting for remaining samples.
			for _, ts := range dp.targets {
				p.startProbeLocked(dp, ts, added, false)
			}
		}
		p.mu.Unlock()
	}
}

func (p *ProxyPoolResolver) lookupUncached(ctx context.Context, host string) ([]netip.Addr, error) {
	base := p.baseResolver()
	if base == nil {
		return nil, ErrIPNotFound
	}
	if u, ok := base.(UncachedResolver); ok {
		if DisableIPv6 {
			return u.LookupIPv4Uncached(ctx, host)
		}
		return u.LookupIPUncached(ctx, host)
	}
	if DisableIPv6 {
		return base.LookupIPv4(ctx, host)
	}
	return base.LookupIP(ctx, host)
}

func (p *ProxyPoolResolver) startProbeLocked(dp *domainPool, ts *targetState, ips []netip.Addr, all bool) {
	if p.closed || ts == nil || ts.key.port == "" {
		return
	}

	if ts.probing {
		if all {
			ts.pendingAll = true
		} else {
			if ts.pendingProbe == nil {
				ts.pendingProbe = make(map[netip.Addr]struct{}, len(ips))
			}
			for _, ip := range ips {
				ip = ip.Unmap()
				if isProbeableIP(ip) {
					ts.pendingProbe[ip] = struct{}{}
				}
			}
		}
		return
	}

	var batch []netip.Addr
	if all {
		batch = collectProbeableDomainIPsLocked(dp)
	} else {
		seen := make(map[netip.Addr]struct{}, len(ips))
		for _, ip := range ips {
			ip = ip.Unmap()
			if !isProbeableIP(ip) {
				continue
			}
			if _, ok := dp.ips[ip]; !ok {
				continue
			}
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			batch = append(batch, ip)
		}
	}

	if len(batch) == 0 {
		return
	}

	ts.probing = true
	probeFn := ts.probeFn
	p.wg.Add(1)
	go p.probeTargetLoop(dp, ts, batch, probeFn)
}

type probeIPResult struct {
	ip          netip.Addr
	attempts    int
	successes   int
	medianRTT   time.Duration
	interrupted bool
}

func (p *ProxyPoolResolver) probeTargetLoop(dp *domainPool, ts *targetState, batch []netip.Addr, probeFn ProxyProbeDialFunc) {
	defer p.wg.Done()

	for {
		if p.ctx.Err() != nil {
			p.mu.Lock()
			ts.probing = false
			ts.pendingAll = false
			ts.pendingProbe = nil
			p.mu.Unlock()
			return
		}

		results := p.probeBatch(batch, ts.key.port, probeFn)

		if p.ctx.Err() != nil {
			p.mu.Lock()
			ts.probing = false
			ts.pendingAll = false
			ts.pendingProbe = nil
			p.mu.Unlock()
			return
		}

		now := time.Now()
		var logSummary string
		var nextBatch []netip.Addr
		var nextProbeFn ProxyProbeDialFunc

		p.mu.Lock()
		active := !p.closed && p.domains[dp.domain] == dp
		if active {
			for _, res := range results {
				if res.interrupted {
					continue
				}
				if _, exists := dp.ips[res.ip]; !exists {
					continue
				}
				p.applyProbeResultLocked(ts, res, now)
			}
			ts.lastProbe = now
			logSummary = p.buildProbeSummaryLocked(dp, ts, now)

			// Check if additional IPs or a full re-probe were queued while probing.
			if ts.pendingAll {
				ts.pendingAll = false
				ts.pendingProbe = nil
				nextBatch = collectProbeableDomainIPsLocked(dp)
				nextProbeFn = ts.probeFn
			} else if len(ts.pendingProbe) > 0 {
				nextBatch = make([]netip.Addr, 0, len(ts.pendingProbe))
				for ip := range ts.pendingProbe {
					if _, exists := dp.ips[ip]; exists && isProbeableIP(ip) {
						nextBatch = append(nextBatch, ip)
					}
				}
				ts.pendingProbe = nil
				nextProbeFn = ts.probeFn
			}
		}

		if len(nextBatch) == 0 {
			ts.probing = false
			ts.pendingAll = false
			ts.pendingProbe = nil
		}
		p.mu.Unlock()

		if logSummary != "" {
			log.Infoln("%s", logSummary)
		}

		if len(nextBatch) == 0 {
			return
		}
		batch = nextBatch
		probeFn = nextProbeFn
	}
}

func (p *ProxyPoolResolver) probeBatch(ips []netip.Addr, port string, probeFn ProxyProbeDialFunc) []probeIPResult {
	results := make([]probeIPResult, len(ips))
	dialFn := probeFn
	if dialFn == nil {
		dialFn = getDefaultProxyProbeDialer()
	}

	semSize := proxyPoolMaxProbeConcurrent
	if len(ips) < semSize {
		semSize = len(ips)
	}
	sem := make(chan struct{}, semSize)

	var wg sync.WaitGroup
	for idx, ip := range ips {
		if p.ctx.Err() != nil {
			results[idx] = probeIPResult{ip: ip, interrupted: true}
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, targetIP netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = p.probeIP(targetIP, port, dialFn)
		}(idx, ip)
	}
	wg.Wait()
	return results
}

func (p *ProxyPoolResolver) probeIP(ip netip.Addr, port string, dialFn ProxyProbeDialFunc) probeIPResult {
	attempts := p.cfg.ProbeAttempts
	if attempts <= 0 {
		attempts = 1
	}
	network := "tcp4"
	if ip.Is6() {
		network = "tcp6"
	}

	type attemptOutcome struct {
		err error
		rtt time.Duration
	}

	outcomes := make([]attemptOutcome, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if p.ctx.Err() != nil {
				outcomes[idx].err = p.ctx.Err()
				return
			}
			aCtx, cancel := context.WithTimeout(p.ctx, p.cfg.ProbeTimeout)
			defer cancel()

			start := time.Now()
			conn, err := dialFn(aCtx, network, ip, port)
			rtt := time.Since(start)
			if conn != nil {
				_ = conn.Close()
			}
			if rtt < time.Microsecond {
				rtt = time.Microsecond
			}
			outcomes[idx] = attemptOutcome{err: err, rtt: rtt}
		}(i)
	}
	wg.Wait()

	if p.ctx.Err() != nil {
		return probeIPResult{ip: ip, attempts: attempts, interrupted: true}
	}

	rtts := make([]time.Duration, 0, attempts)
	for _, out := range outcomes {
		if out.err == nil {
			rtts = append(rtts, out.rtt)
		}
	}

	return probeIPResult{
		ip:        ip,
		attempts:  attempts,
		successes: len(rtts),
		medianRTT: medianDuration(rtts),
	}
}

func (p *ProxyPoolResolver) applyProbeResultLocked(ts *targetState, res probeIPResult, now time.Time) {
	h := ts.getOrCreateHealth(res.ip)
	h.lastProbe = now
	h.probed = true

	if res.successes == 0 {
		h.failCount++
		h.lastLossRate = 1.0
		h.cooldownUntil = now.Add(p.calcCooldown(h.failCount))
		return
	}

	h.successCount += res.successes
	h.lastSuccess = now

	if res.successes == res.attempts {
		// Clean 100% probe success.
		h.failCount = 0
		h.cooldownUntil = time.Time{}
		h.lastLossRate = 0
		h.ewmaRTT = updateEWMA(h.ewmaRTT, res.medianRTT)
		return
	}

	// Partial packet loss: keep available as degraded backup with failure bump + latency penalty
	// so clean 100% IPs always rank strictly ahead of lossy IPs.
	lossRate := float64(res.attempts-res.successes) / float64(res.attempts)
	h.failCount++
	h.cooldownUntil = time.Time{}
	h.lastLossRate = lossRate
	penalizedRTT := res.medianRTT + time.Duration(lossRate*float64(proxyPoolLossPenalty))
	updated := updateEWMA(h.ewmaRTT, penalizedRTT)
	if penalizedRTT > updated {
		updated = penalizedRTT
	}
	h.ewmaRTT = updated
}

func (p *ProxyPoolResolver) getOrCreateDomainLocked(domain string) *domainPool {
	dp := p.domains[domain]
	if dp == nil {
		dp = &domainPool{
			domain:  domain,
			ips:     make(map[netip.Addr]*ipEntry),
			targets: make(map[targetKey]*targetState),
		}
		p.domains[domain] = dp
	}
	return dp
}

func (dp *domainPool) getOrCreateTarget(port, scope string, probeFn ProxyProbeDialFunc) *targetState {
	key := targetKey{port: port, scope: scope}
	ts := dp.targets[key]
	if ts == nil {
		// Cap target map size to prevent unbounded growth across arbitrary ports/scopes.
		if len(dp.targets) >= proxyPoolMaxTargetsPerHost {
			var oldestKey targetKey
			var oldestTime time.Time
			found := false
			for k, existing := range dp.targets {
				if existing.probing {
					continue
				}
				if !found || existing.lastProbe.Before(oldestTime) {
					oldestKey = k
					oldestTime = existing.lastProbe
					found = true
				}
			}
			if found {
				delete(dp.targets, oldestKey)
			}
		}
		ts = &targetState{
			key:     key,
			health:  make(map[netip.Addr]*ipHealth),
			probeFn: probeFn,
		}
		dp.targets[key] = ts
	} else if probeFn != nil {
		ts.probeFn = probeFn
	}
	return ts
}

func (ts *targetState) getOrCreateHealth(ip netip.Addr) *ipHealth {
	h := ts.health[ip]
	if h == nil {
		h = &ipHealth{}
		ts.health[ip] = h
	}
	return h
}

func (p *ProxyPoolResolver) mergeIPsLocked(dp *domainPool, ips []netip.Addr, now time.Time) []netip.Addr {
	var added []netip.Addr
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if !isUsablePoolIP(ip) {
			continue
		}
		if entry, ok := dp.ips[ip]; ok {
			entry.lastSeen = now
		} else {
			dp.ips[ip] = &ipEntry{
				addr:      ip,
				firstSeen: now,
				lastSeen:  now,
			}
			added = append(added, ip)
		}
	}

	p.evictStaleAndExcessLocked(dp, now)

	// Filter added list to IPs that survived MaxPoolSize eviction.
	if len(added) > 0 {
		kept := added[:0]
		for _, ip := range added {
			if _, ok := dp.ips[ip]; ok {
				kept = append(kept, ip)
			}
		}
		added = kept
	}
	return added
}

func (p *ProxyPoolResolver) evictStaleAndExcessLocked(dp *domainPool, now time.Time) {
	// Evict stale entries older than IPTTL when at least one non-stale entry exists.
	if len(dp.ips) > 1 && p.cfg.IPTTL > 0 {
		nonStale := 0
		for _, entry := range dp.ips {
			if now.Sub(entry.lastSeen) <= p.cfg.IPTTL {
				nonStale++
			}
		}
		if nonStale > 0 {
			for ip, entry := range dp.ips {
				if now.Sub(entry.lastSeen) > p.cfg.IPTTL {
					delete(dp.ips, ip)
					for _, ts := range dp.targets {
						delete(ts.health, ip)
					}
				}
			}
		}
	}

	// Cap pool at MaxPoolSize, evicting the worst / oldest entries first.
	for len(dp.ips) > p.cfg.MaxPoolSize {
		victim := p.pickEvictionVictimLocked(dp, now)
		if !victim.IsValid() {
			break
		}
		delete(dp.ips, victim)
		for _, ts := range dp.targets {
			delete(ts.health, victim)
		}
	}
}

func (p *ProxyPoolResolver) pickEvictionVictimLocked(dp *domainPool, now time.Time) netip.Addr {
	var victim netip.Addr
	var victimScore ipEval
	first := true

	for ip, entry := range dp.ips {
		ev := p.evalAggregateHealth(dp, ip, entry, now)
		if first || isWorseForEviction(ev, victimScore) {
			victim = ip
			victimScore = ev
			first = false
		}
	}
	return victim
}

// isWorseForEviction returns true if a should be evicted before b.
func isWorseForEviction(a, b ipEval) bool {
	// Prefer evicting cooled-down / unhealthy entries first.
	if a.inCooldown != b.inCooldown {
		return a.inCooldown
	}
	// Then highest total failure count (TCP + handshake).
	aFails := a.failCount + a.handshakeFailCount
	bFails := b.failCount + b.handshakeFailCount
	if aFails != bFails {
		return aFails > bFails
	}
	// Then highest handshake failure count on tie.
	if a.handshakeFailCount != b.handshakeFailCount {
		return a.handshakeFailCount > b.handshakeFailCount
	}
	// Then highest loss rate.
	if a.lossRate != b.lossRate {
		return a.lossRate > b.lossRate
	}
	// Then oldest lastSeen.
	if !a.lastSeen.Equal(b.lastSeen) {
		return a.lastSeen.Before(b.lastSeen)
	}
	// Then highest ewmaRTT.
	if a.ewmaRTT != b.ewmaRTT {
		return a.ewmaRTT > b.ewmaRTT
	}
	return a.ip.Compare(b.ip) > 0
}

func effectiveCooldown(h *ipHealth) time.Time {
	if h == nil {
		return time.Time{}
	}
	if h.handshakeCooldownUntil.After(h.cooldownUntil) {
		return h.handshakeCooldownUntil
	}
	return h.cooldownUntil
}

func (p *ProxyPoolResolver) handshakePenaltyWindow() time.Duration {
	if p != nil && p.cfg.MaxCooldown > 0 {
		return p.cfg.MaxCooldown
	}
	return DefaultProxyIPPoolConfig().MaxCooldown
}

func (p *ProxyPoolResolver) hasActiveHandshakePenalty(h *ipHealth, now time.Time) bool {
	if h == nil || h.handshakeFailCount <= 0 || h.handshakeCooldownUntil.IsZero() {
		return false
	}
	return now.Before(h.handshakeCooldownUntil.Add(p.handshakePenaltyWindow()))
}

type ipEval struct {
	ip                 netip.Addr
	inCooldown         bool
	tier               int // 0: clean probed, 1: unprobed / handshake probation, 2: degraded/previously failed
	ewmaRTT            time.Duration
	failCount          int
	handshakeFailCount int
	lossRate           float64
	cooldownUntil      time.Time
	tcpCooldown        bool
	handshakeCooldown  bool
	lastSeen           time.Time
}

func (p *ProxyPoolResolver) evalTargetHealth(dp *domainPool, ts *targetState, ip netip.Addr, now time.Time) ipEval {
	var entry *ipEntry
	if dp != nil {
		entry = dp.ips[ip]
	}
	if ts != nil {
		if h := ts.health[ip]; h != nil {
			return p.evalFromSingleHealth(ip, entry, h, now)
		}
	}
	ev := ipEval{ip: ip, tier: 1}
	if entry != nil {
		ev.lastSeen = entry.lastSeen
	}
	return ev
}

func (p *ProxyPoolResolver) evalAggregateHealth(dp *domainPool, ip netip.Addr, entry *ipEntry, now time.Time) ipEval {
	ev := ipEval{ip: ip, tier: 1}
	if entry != nil {
		ev.lastSeen = entry.lastSeen
	}
	if dp == nil || len(dp.targets) == 0 {
		return ev
	}

	var healthyRecords []*ipHealth
	var cooldownRecords []*ipHealth

	for _, ts := range dp.targets {
		h := ts.health[ip]
		if h == nil {
			continue
		}
		if now.Before(effectiveCooldown(h)) {
			cooldownRecords = append(cooldownRecords, h)
		} else {
			healthyRecords = append(healthyRecords, h)
		}
	}

	if len(healthyRecords) == 0 && len(cooldownRecords) == 0 {
		return ev
	}

	// If healthy on at least one (port, scope) target, pick the best healthy record.
	// This prevents an unreachable scope (e.g. intranet Ethernet) from poisoning a healthy one (Wi-Fi).
	if len(healthyRecords) > 0 {
		best := p.evalFromSingleHealth(ip, entry, healthyRecords[0], now)
		for _, h := range healthyRecords[1:] {
			cand := p.evalFromSingleHealth(ip, entry, h, now)
			if healthyLess(cand, best) {
				best = cand
			}
		}
		return best
	}

	// Cooled down on every target where this IP was tried: pick the least-bad cooldown record.
	best := p.evalFromSingleHealth(ip, entry, cooldownRecords[0], now)
	for _, h := range cooldownRecords[1:] {
		cand := p.evalFromSingleHealth(ip, entry, h, now)
		if unhealthyLess(cand, best) {
			best = cand
		}
	}
	return best
}

func (p *ProxyPoolResolver) evalFromSingleHealth(ip netip.Addr, entry *ipEntry, h *ipHealth, now time.Time) ipEval {
	effCD := effectiveCooldown(h)
	tcpCD := now.Before(h.cooldownUntil)
	hsCD := now.Before(h.handshakeCooldownUntil)
	ev := ipEval{
		ip:                 ip,
		ewmaRTT:            h.ewmaRTT,
		failCount:          h.failCount,
		handshakeFailCount: h.handshakeFailCount,
		lossRate:           h.lastLossRate,
		cooldownUntil:      effCD,
		tcpCooldown:        tcpCD,
		handshakeCooldown:  hsCD,
	}
	if entry != nil {
		ev.lastSeen = entry.lastSeen
	}
	if tcpCD || hsCD {
		ev.inCooldown = true
		return ev
	}
	if p.hasActiveHandshakePenalty(h, now) {
		ev.tier = 2
		return ev
	}
	if !h.probed {
		ev.tier = 1
		return ev
	}
	if h.failCount > 0 || h.lastLossRate > 0 {
		ev.tier = 2
		return ev
	}
	if h.handshakeFailCount > 0 {
		// Past handshake penalty decay window with clean TCP health: allow Tier 1 probation
		// so a recovered IP can be re-tested without outranking clean Tier 0 IPs.
		ev.tier = 1
		return ev
	}
	ev.tier = 0
	return ev
}

func (p *ProxyPoolResolver) rankTargetIPWaves(dp *domainPool, ts *targetState, ips []netip.Addr, now time.Time) (primary, backup []netip.Addr, allUnhealthy bool) {
	if len(ips) == 0 {
		return nil, nil, false
	}
	evals := make([]ipEval, 0, len(ips))
	for _, ip := range ips {
		evals = append(evals, p.evalTargetHealth(dp, ts, ip, now))
	}
	return partitionAndSortEvalWaves(evals)
}

func (p *ProxyPoolResolver) rankAggregateIPs(dp *domainPool, ips []netip.Addr, now time.Time) ([]netip.Addr, bool) {
	if len(ips) == 0 {
		return nil, false
	}
	evals := make([]ipEval, 0, len(ips))
	for _, ip := range ips {
		var entry *ipEntry
		if dp != nil {
			entry = dp.ips[ip]
		}
		evals = append(evals, p.evalAggregateHealth(dp, ip, entry, now))
	}
	return partitionAndSortEvals(evals)
}

func partitionAndSortEvalWaves(evals []ipEval) (primary, backup []netip.Addr, allUnhealthy bool) {
	if len(evals) == 0 {
		return nil, nil, false
	}

	healthy := make([]ipEval, 0, len(evals))
	unhealthy := make([]ipEval, 0, len(evals))

	for _, ev := range evals {
		if ev.inCooldown {
			unhealthy = append(unhealthy, ev)
		} else {
			healthy = append(healthy, ev)
		}
	}

	if len(healthy) > 0 {
		sort.Slice(healthy, func(i, j int) bool {
			return healthyLess(healthy[i], healthy[j])
		})
		for _, ev := range healthy {
			if ev.tier <= 1 {
				primary = append(primary, ev.ip)
			} else {
				backup = append(backup, ev.ip)
			}
		}
		if len(primary) == 0 && len(backup) > 0 {
			primary = backup
			backup = nil
		}
		return primary, backup, false
	}

	sort.Slice(unhealthy, func(i, j int) bool {
		return unhealthyLess(unhealthy[i], unhealthy[j])
	})
	primary = make([]netip.Addr, len(unhealthy))
	for i, ev := range unhealthy {
		primary[i] = ev.ip
	}
	return primary, nil, true
}

func partitionAndSortEvals(evals []ipEval) ([]netip.Addr, bool) {
	primary, backup, allUnhealthy := partitionAndSortEvalWaves(evals)
	if len(backup) == 0 {
		return primary, allUnhealthy
	}
	out := make([]netip.Addr, 0, len(primary)+len(backup))
	out = append(out, primary...)
	out = append(out, backup...)
	return out, allUnhealthy
}

func healthyLess(a, b ipEval) bool {
	if a.tier != b.tier {
		return a.tier < b.tier
	}
	switch a.tier {
	case 0:
		if a.ewmaRTT != b.ewmaRTT {
			return a.ewmaRTT < b.ewmaRTT
		}
		if !a.lastSeen.Equal(b.lastSeen) {
			return a.lastSeen.After(b.lastSeen)
		}
		return a.ip.Compare(b.ip) < 0
	case 1:
		if a.handshakeFailCount != b.handshakeFailCount {
			return a.handshakeFailCount < b.handshakeFailCount
		}
		if !a.lastSeen.Equal(b.lastSeen) {
			return a.lastSeen.After(b.lastSeen)
		}
		return a.ip.Compare(b.ip) < 0
	default: // tier 2: degraded/lossy or expired cooldown
		if a.handshakeFailCount != b.handshakeFailCount {
			return a.handshakeFailCount < b.handshakeFailCount
		}
		if a.lossRate != b.lossRate {
			return a.lossRate < b.lossRate
		}
		if a.ewmaRTT != b.ewmaRTT {
			if a.ewmaRTT == 0 {
				return false
			}
			if b.ewmaRTT == 0 {
				return true
			}
			return a.ewmaRTT < b.ewmaRTT
		}
		if a.failCount != b.failCount {
			return a.failCount < b.failCount
		}
		if !a.lastSeen.Equal(b.lastSeen) {
			return a.lastSeen.After(b.lastSeen)
		}
		return a.ip.Compare(b.ip) < 0
	}
}

func unhealthyLess(a, b ipEval) bool {
	aFails := a.failCount + a.handshakeFailCount
	bFails := b.failCount + b.handshakeFailCount
	if aFails != bFails {
		return aFails < bFails
	}
	if !a.cooldownUntil.Equal(b.cooldownUntil) {
		return a.cooldownUntil.Before(b.cooldownUntil)
	}
	if !a.lastSeen.Equal(b.lastSeen) {
		return a.lastSeen.After(b.lastSeen)
	}
	return a.ip.Compare(b.ip) < 0
}

func hasHealthyTargetIPLocked(dp *domainPool, ts *targetState, now time.Time) bool {
	if len(dp.ips) == 0 {
		return false
	}
	for ip := range dp.ips {
		if !isUsablePoolIP(ip) {
			continue
		}
		if DisableIPv6 && !ip.Is4() {
			continue
		}
		h := ts.health[ip]
		if h == nil || !now.Before(effectiveCooldown(h)) {
			return true
		}
	}
	return false
}

func collectDomainIPsLocked(dp *domainPool, family lookupFamily) []netip.Addr {
	if dp == nil || len(dp.ips) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(dp.ips))
	for ip := range dp.ips {
		if !isUsablePoolIP(ip) {
			continue
		}
		if matchesLookupFamily(ip, family) {
			out = append(out, ip)
		}
	}
	return out
}

func collectProbeableDomainIPsLocked(dp *domainPool) []netip.Addr {
	if dp == nil || len(dp.ips) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(dp.ips))
	for ip := range dp.ips {
		if isProbeableIP(ip) {
			out = append(out, ip)
		}
	}
	return out
}

func collectUnprobedIPsLocked(dp *domainPool, ts *targetState) []netip.Addr {
	if dp == nil || ts == nil {
		return nil
	}
	var out []netip.Addr
	for ip := range dp.ips {
		if !isProbeableIP(ip) {
			continue
		}
		h := ts.health[ip]
		if h == nil || !h.probed {
			out = append(out, ip)
		}
	}
	return out
}

func (p *ProxyPoolResolver) calcCooldown(failCount int) time.Duration {
	base := p.cfg.BaseCooldown
	maxCD := p.cfg.MaxCooldown
	if base <= 0 {
		base = DefaultProxyIPPoolConfig().BaseCooldown
	}
	if maxCD < base {
		maxCD = base
	}
	if failCount <= 1 {
		return base
	}
	cd := base
	for i := 1; i < failCount; i++ {
		if cd >= maxCD/2 {
			return maxCD
		}
		cd *= 2
	}
	if cd > maxCD {
		return maxCD
	}
	return cd
}

func updateEWMA(prev, sample time.Duration) time.Duration {
	if sample < time.Microsecond {
		sample = time.Microsecond
	}
	if prev <= 0 {
		return sample
	}
	next := time.Duration(proxyPoolEWMAAlpha*float64(sample) + (1-proxyPoolEWMAAlpha)*float64(prev))
	if next < time.Microsecond {
		return time.Microsecond
	}
	return next
}

func medianDuration(vals []time.Duration) time.Duration {
	n := len(vals)
	if n == 0 {
		return 0
	}
	sort.Slice(vals, func(i, j int) bool {
		return vals[i] < vals[j]
	})
	if n%2 == 1 {
		return vals[n/2]
	}
	return (vals[n/2-1] + vals[n/2]) / 2
}

func lookupFromBase(ctx context.Context, base Resolver, host string, family lookupFamily) ([]netip.Addr, error) {
	switch family {
	case lookupFamilyV4:
		return base.LookupIPv4(ctx, host)
	case lookupFamilyV6:
		return base.LookupIPv6(ctx, host)
	default:
		return base.LookupIP(ctx, host)
	}
}

func normalizeDomain(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func parseLiteralIP(host string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func isUsablePoolIP(ip netip.Addr) bool {
	return ip.IsValid() && !IsFakeIP(ip)
}

func isProbeableIP(ip netip.Addr) bool {
	if !isUsablePoolIP(ip) {
		return false
	}
	if DisableIPv6 && !ip.Is4() {
		return false
	}
	return true
}

func sanitizeIPs(ips []netip.Addr) []netip.Addr {
	if len(ips) == 0 {
		return nil
	}
	seen := make(map[netip.Addr]struct{}, len(ips))
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if !isUsablePoolIP(ip) {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}

func matchesLookupFamily(ip netip.Addr, family lookupFamily) bool {
	if !ip.IsValid() {
		return false
	}
	switch family {
	case lookupFamilyV4:
		return ip.Is4()
	case lookupFamilyV6:
		return ip.Is6()
	default:
		if DisableIPv6 {
			return ip.Is4()
		}
		return true
	}
}

func filterByLookupFamily(ips []netip.Addr, family lookupFamily) []netip.Addr {
	if len(ips) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if matchesLookupFamily(ip, family) {
			out = append(out, ip)
		}
	}
	return out
}

func matchesNetworkFamily(network string, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	switch network {
	case "tcp4", "udp4":
		return ip.Is4()
	case "tcp6", "udp6":
		return ip.Is6()
	default:
		if DisableIPv6 {
			return ip.Is4()
		}
		return true
	}
}

func filterByNetworkFamily(ips []netip.Addr, network string) []netip.Addr {
	if len(ips) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if matchesNetworkFamily(network, ip) {
			out = append(out, ip)
		}
	}
	return out
}

func searchStaticHosts(rawHost, normalizedDomain string) (*HostValue, bool) {
	if DefaultHosts.DomainTrie == nil {
		return nil, false
	}
	if node, ok := DefaultHosts.Search(rawHost, false); ok {
		return node, true
	}
	if normalizedDomain != "" && normalizedDomain != rawHost {
		if node, ok := DefaultHosts.Search(normalizedDomain, false); ok {
			return node, true
		}
	}
	return nil, false
}

func sortIPs(ips []netip.Addr) {
	sort.Slice(ips, func(i, j int) bool {
		return ips[i].Compare(ips[j]) < 0
	})
}

func formatIPList(ips []netip.Addr) string {
	parts := make([]string, len(ips))
	for i, ip := range ips {
		parts[i] = ip.String()
	}
	return strings.Join(parts, ", ")
}

func formatTargetLabel(domain, port, scope string) string {
	if port == "" && scope == "" {
		return domain
	}
	if scope != "" {
		return fmt.Sprintf("%s:%s(%s)", domain, port, scope)
	}
	return fmt.Sprintf("%s:%s", domain, port)
}

func (p *ProxyPoolResolver) buildProbeSummaryLocked(dp *domainPool, ts *targetState, now time.Time) string {
	if dp == nil || ts == nil || len(dp.ips) == 0 {
		return ""
	}

	var healthyEvals []ipEval
	var unhealthyEvals []ipEval
	for ip := range dp.ips {
		if !isProbeableIP(ip) {
			continue
		}
		ev := p.evalTargetHealth(dp, ts, ip, now)
		if ev.inCooldown {
			unhealthyEvals = append(unhealthyEvals, ev)
		} else {
			healthyEvals = append(healthyEvals, ev)
		}
	}

	sort.Slice(healthyEvals, func(i, j int) bool {
		return healthyLess(healthyEvals[i], healthyEvals[j])
	})
	sort.Slice(unhealthyEvals, func(i, j int) bool {
		return unhealthyLess(unhealthyEvals[i], unhealthyEvals[j])
	})

	healthyParts := make([]string, 0, len(healthyEvals))
	for _, ev := range healthyEvals {
		var tags []string
		if ev.ewmaRTT > 0 {
			tags = append(tags, formatDuration(ev.ewmaRTT))
		}
		if ev.lossRate > 0 {
			tags = append(tags, fmt.Sprintf("loss=%.0f%%", ev.lossRate*100))
		}
		if ev.handshakeFailCount > 0 {
			tags = append(tags, fmt.Sprintf("hs_fail=%d", ev.handshakeFailCount))
		}
		if len(tags) > 0 {
			healthyParts = append(healthyParts, fmt.Sprintf("%s(%s)", ev.ip, strings.Join(tags, ",")))
		} else {
			healthyParts = append(healthyParts, ev.ip.String())
		}
	}

	unhealthyParts := make([]string, 0, len(unhealthyEvals))
	for _, ev := range unhealthyEvals {
		rem := ev.cooldownUntil.Sub(now)
		if rem < 0 {
			rem = 0
		}
		var tags []string
		if ev.failCount > 0 || ev.handshakeFailCount == 0 {
			tags = append(tags, fmt.Sprintf("fail=%d", ev.failCount))
		}
		if ev.handshakeFailCount > 0 {
			tags = append(tags, fmt.Sprintf("hs_fail=%d", ev.handshakeFailCount))
		}
		tags = append(tags, fmt.Sprintf("cd=%s", formatDuration(rem)))
		unhealthyParts = append(unhealthyParts, fmt.Sprintf("%s(%s)", ev.ip, strings.Join(tags, ",")))
	}

	return fmt.Sprintf("[ProxyIPPool] probe %s pool=%d healthy=[%s] unhealthy=[%s]",
		formatTargetLabel(dp.domain, ts.key.port, ts.key.scope),
		len(healthyEvals)+len(unhealthyEvals),
		strings.Join(healthyParts, ", "),
		strings.Join(unhealthyParts, ", "),
	)
}

func formatDuration(d time.Duration) string {
	if d >= time.Second {
		return d.Round(time.Second).String()
	}
	if d >= time.Millisecond {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(time.Microsecond).String()
}
