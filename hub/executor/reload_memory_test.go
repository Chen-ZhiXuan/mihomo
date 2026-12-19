package executor

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/sniffer"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
)

type trackingResolver struct {
	resolver.Resolver
	cleared atomic.Int32
	reset   atomic.Int32
	closed  atomic.Int32
}

func (r *trackingResolver) ClearCache()      { r.cleared.Add(1) }
func (r *trackingResolver) ResetConnection() { r.reset.Add(1) }
func (r *trackingResolver) Close() error     { r.closed.Add(1); return nil }

func makeLargeInlineConfig(prefix string, count int) *config.Config {
	payload := make([]string, count)
	for i := 0; i < count; i++ {
		payload[i] = fmt.Sprintf("%s-domain-%d.example.com", prefix, i)
	}
	rp := provider.NewInlineProvider(prefix+"-rules", P.Domain, payload, nil)
	return &config.Config{
		General: &config.General{
			Mode: tunnel.Rule,
		},
		DNS:        &config.DNS{Enable: false},
		NTP:        &config.NTP{Enable: false},
		Sniffer:    &sniffer.Config{Enable: false},
		Controller: &config.Controller{},
		Experimental: &config.Experimental{},
		Profile:    &config.Profile{},
		TLS:        &config.TLS{},
		IPTables:   &config.IPTables{},
		Proxies:    map[string]C.Proxy{},
		Providers:  map[string]P.ProxyProvider{},
		RuleProviders: map[string]P.RuleProvider{
			rp.Name(): rp,
		},
	}
}

func TestApplyConfigReleasesOldRuleProvidersResolverAndHeap(t *testing.T) {
	t.Cleanup(func() {
		ApplyConfig(makeLargeInlineConfig("cleanup", 1), false)
	})

	// Seed a tracking resolver so we can assert releaseResolver closes it on switch.
	prevResolver := &trackingResolver{}
	resolver.DefaultResolver = prevResolver

	// Also verify dns.Resolvers implements io.Closer (Close method).
	var _ interface{ Close() error } = dns.Resolvers{}

	// Warm up with a large profile.
	firstCfg := makeLargeInlineConfig("subA", 20000)
	firstRP := firstCfg.RuleProviders["subA-rules"]
	ApplyConfig(firstCfg, false)
	if prevResolver.closed.Load() != 1 {
		t.Fatalf("expected old resolver Close() to be called once, got %d", prevResolver.closed.Load())
	}

	var baseline runtime.MemStats
	runtime.ReadMemStats(&baseline)

	// Switch repeatedly between distinct large inline rule-set profiles.
	var prevRP P.RuleProvider = firstRP
	for i := 0; i < 6; i++ {
		cfg := makeLargeInlineConfig(fmt.Sprintf("sub%d", i), 20000)
		nextRP := cfg.RuleProviders[fmt.Sprintf("sub%d-rules", i)]
		ApplyConfig(cfg, false)
		if prevRP.Count() != 0 {
			t.Fatalf("iteration %d: retired rule provider %s was not closed (count=%d)", i, prevRP.Name(), prevRP.Count())
		}
		if nextRP.Count() != 20000 {
			t.Fatalf("iteration %d: active rule provider %s lost rules (count=%d)", i, nextRP.Name(), nextRP.Count())
		}
		prevRP = nextRP
	}

	// Switch to a tiny profile and ensure heap drops significantly below baseline (single large profile).
	ApplyConfig(makeLargeInlineConfig("tiny", 2), false)
	if prevRP.Count() != 0 {
		t.Fatalf("last retired rule provider %s was not closed (count=%d)", prevRP.Name(), prevRP.Count())
	}

	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if after.HeapAlloc >= baseline.HeapAlloc {
		t.Fatalf("expected HeapAlloc after switching to tiny profile (%d) to drop below large profile baseline (%d)", after.HeapAlloc, baseline.HeapAlloc)
	}
}
