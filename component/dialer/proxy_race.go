package dialer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
)

const defaultProxyRaceCount = 3

func proxyProbeDial(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
	return dialContext(ctx, network, ip, port, option{})
}

func init() {
	// Inject a TUN-safe TCP probe dialer that inherits DefaultInterface,
	// DefaultInterfaceFinder, DefaultRoutingMark, and DefaultSocketHook.
	resolver.SetProxyProbeDialer(proxyProbeDial)
}

func matchProxyPool(network, address string, r resolver.Resolver) (*resolver.ProxyPoolResolver, string, bool) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, "", false
	}

	host, _, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, "", false
	}

	if _, parseErr := netip.ParseAddr(host); parseErr == nil {
		return nil, "", false
	}

	if pool, ok := r.(*resolver.ProxyPoolResolver); ok {
		if pool != nil && pool.Enabled() {
			return pool, host, true
		}
		return nil, "", false
	}

	// Support dialer-proxy chains (e.g. proxy -> Direct with interface-name):
	// Direct passes WithResolver(DirectHostResolver), so r is not ProxyPoolResolver,
	// but registered proxy server hostnames still match the active proxy pool while
	// non-proxy direct websites remain untouched.
	if pool, ok := resolver.ProxyServerHostResolver.(*resolver.ProxyPoolResolver); ok && pool != nil && pool.Enabled() && pool.IsProxyHost(host) {
		return pool, host, true
	}

	return nil, "", false
}

func buildDialScope(opt option) string {
	if opt.routingMark != 0 {
		if opt.interfaceName != "" {
			return fmt.Sprintf("%s#%d", opt.interfaceName, opt.routingMark)
		}
		return fmt.Sprintf("#%d", opt.routingMark)
	}
	return opt.interfaceName
}

func buildProbeDialFunc(opt option) resolver.ProxyProbeDialFunc {
	if opt.interfaceName == "" && !opt.fallbackBind && opt.routingMark == 0 && opt.netDialer == nil {
		return nil
	}
	probeOpt := option{
		interfaceName: opt.interfaceName,
		fallbackBind:  opt.fallbackBind,
		routingMark:   opt.routingMark,
		netDialer:     opt.netDialer,
	}
	return func(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, error) {
		return dialContext(ctx, network, ip, port, probeOpt)
	}
}

func raceProxyDialContext(
	ctx context.Context,
	pool *resolver.ProxyPoolResolver,
	network, host string,
	ips []netip.Addr,
	port string,
	opt option,
) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	scope := buildDialScope(opt)
	probeFn := buildProbeDialFunc(opt)

	candidates := pool.SelectCandidates(network, host, port, scope, ips, probeFn)
	if len(candidates) == 0 {
		candidates = ips
	}
	candidates = dedupeCandidates(candidates)
	if len(candidates) == 0 {
		return nil, ErrorNoIpAddress
	}

	candidates = orderCandidatesByPrefer(network, candidates, opt.prefer)

	cfg := pool.Config()
	raceCount := cfg.RaceCount
	if raceCount <= 0 {
		raceCount = defaultProxyRaceCount
	}
	if raceCount > len(candidates) {
		raceCount = len(candidates)
	}
	stagger := cfg.RaceStaggerDelay
	if stagger < 0 {
		stagger = 0
	}

	wave := candidates[:raceCount]
	rest := candidates[raceCount:]

	conn, ok, errs := raceIPs(ctx, pool, network, host, scope, wave, port, opt, stagger)
	if ok {
		return conn, nil
	}

	if len(rest) > 0 && ctx.Err() == nil {
		var restErrs []error
		conn, ok, restErrs = raceIPs(ctx, pool, network, host, scope, rest, port, opt, stagger)
		if ok {
			return conn, nil
		}
		errs = append(errs, restErrs...)
	}

	if ctx.Err() == nil {
		pool.TriggerRefresh(host, port, scope, probeFn)
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, ErrorNoIpAddress
}

type raceResult struct {
	ip   netip.Addr
	conn net.Conn
	err  error
	rtt  time.Duration
}

func raceIPs(
	ctx context.Context,
	pool *resolver.ProxyPoolResolver,
	network, host, scope string,
	wave []netip.Addr,
	port string,
	opt option,
	stagger time.Duration,
) (net.Conn, bool, []error) {
	if len(wave) == 0 {
		return nil, false, []error{ErrorNoIpAddress}
	}

	if len(wave) == 1 {
		ip := wave[0]
		start := time.Now()
		conn, err := dialContext(ctx, network, ip, port, opt)
		if err == nil {
			pool.RecordDialSuccess(host, port, scope, ip, time.Since(start))
			return conn, true, nil
		}
		if conn != nil {
			_ = conn.Close()
		}
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			pool.RecordDialFailure(host, port, scope, ip)
		}
		return nil, false, []error{err}
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Unbuffered results + done channel guarantees that any late or concurrent
	// winner after we return cannot be stranded in a buffer and always closes
	// its extra net.Conn cleanly.
	results := make(chan raceResult)
	done := make(chan struct{})
	defer close(done)

	launch := func(ip netip.Addr) {
		go func() {
			start := time.Now()
			conn, err := dialContext(raceCtx, network, ip, port, opt)
			res := raceResult{
				ip:   ip,
				conn: conn,
				err:  err,
				rtt:  time.Since(start),
			}
			select {
			case results <- res:
			case <-done:
				if conn != nil {
					_ = conn.Close()
				}
			}
		}()
	}

	errs := make([]error, 0, len(wave))

	if stagger <= 0 {
		for _, ip := range wave {
			launch(ip)
		}
		for completed := 0; completed < len(wave); completed++ {
			select {
			case res := <-results:
				if res.err == nil {
					cancel()
					pool.RecordDialSuccess(host, port, scope, res.ip, res.rtt)
					return res.conn, true, nil
				}
				if res.conn != nil {
					_ = res.conn.Close()
				}
				if ctx.Err() == nil && !errors.Is(res.err, context.Canceled) {
					pool.RecordDialFailure(host, port, scope, res.ip)
				}
				errs = append(errs, res.err)
				if ctx.Err() != nil {
					cancel()
					return nil, false, errs
				}
			case <-ctx.Done():
				cancel()
				errs = append(errs, ctx.Err())
				return nil, false, errs
			}
		}
		return nil, false, errs
	}

	// Staggered (Happy Eyeballs) racing: launch wave[0] immediately, then
	// launch the next candidate whenever an earlier attempt fails or stagger
	// elapses without a winner.
	launch(wave[0])
	launched := 1

	timer := time.NewTimer(stagger)
	defer stopTimer(timer)
	timerC := timer.C

	for completed := 0; completed < len(wave); {
		select {
		case res := <-results:
			completed++
			if res.err == nil {
				cancel()
				pool.RecordDialSuccess(host, port, scope, res.ip, res.rtt)
				return res.conn, true, nil
			}
			if res.conn != nil {
				_ = res.conn.Close()
			}
			if ctx.Err() == nil && !errors.Is(res.err, context.Canceled) {
				pool.RecordDialFailure(host, port, scope, res.ip)
			}
			errs = append(errs, res.err)
			if ctx.Err() != nil {
				cancel()
				return nil, false, errs
			}
			if launched < len(wave) {
				launch(wave[launched])
				launched++
				if launched < len(wave) {
					resetTimer(timer, stagger)
					timerC = timer.C
				} else {
					stopTimer(timer)
					timerC = nil
				}
			}
		case <-timerC:
			if ctx.Err() != nil {
				cancel()
				errs = append(errs, ctx.Err())
				return nil, false, errs
			}
			if launched < len(wave) {
				launch(wave[launched])
				launched++
				if launched < len(wave) {
					timer.Reset(stagger)
				} else {
					timerC = nil
				}
			} else {
				timerC = nil
			}
		case <-ctx.Done():
			cancel()
			errs = append(errs, ctx.Err())
			return nil, false, errs
		}
	}

	return nil, false, errs
}

func orderCandidatesByPrefer(network string, candidates []netip.Addr, prefer int) []netip.Addr {
	if network != "tcp" || (prefer != 4 && prefer != 6) || len(candidates) <= 1 {
		return candidates
	}
	ipv4s, ipv6s := resolver.SortationAddr(candidates)
	if len(ipv4s) == 0 || len(ipv6s) == 0 {
		return candidates
	}
	ordered := make([]netip.Addr, 0, len(candidates))
	if prefer == 4 {
		ordered = append(ordered, ipv4s...)
		ordered = append(ordered, ipv6s...)
	} else {
		ordered = append(ordered, ipv6s...)
		ordered = append(ordered, ipv4s...)
	}
	return ordered
}

func dedupeCandidates(ips []netip.Addr) []netip.Addr {
	if len(ips) == 0 {
		return nil
	}
	if len(ips) == 1 {
		ip := ips[0].Unmap()
		if !ip.IsValid() {
			return nil
		}
		if ips[0].Is4In6() {
			return []netip.Addr{ip}
		}
		return ips
	}
	seen := make(map[netip.Addr]struct{}, len(ips))
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}

func stopTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

func resetTimer(t *time.Timer, d time.Duration) {
	stopTimer(t)
	t.Reset(d)
}
