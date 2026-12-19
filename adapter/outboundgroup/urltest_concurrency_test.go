package outboundgroup

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type concurrencyTrackingProxy struct {
	C.Proxy
	name   string
	active *atomic.Int32
	peak   *atomic.Int32
	delay  time.Duration
}

func (p *concurrencyTrackingProxy) Name() string { return p.name }
func (p *concurrencyTrackingProxy) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error) {
	cur := p.active.Add(1)
	defer p.active.Add(-1)
	for {
		old := p.peak.Load()
		if cur <= old || p.peak.CompareAndSwap(old, cur) {
			break
		}
	}
	select {
	case <-time.After(p.delay):
		return 10, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func TestGroupBaseURLTestBoundsConcurrency(t *testing.T) {
	var active, peak atomic.Int32
	proxies := make([]C.Proxy, 48)
	for i := range proxies {
		proxies[i] = &concurrencyTrackingProxy{
			name:   fmt.Sprintf("node-%d", i),
			active: &active,
			peak:   &peak,
			delay:  10 * time.Millisecond,
		}
	}

	hc := provider.NewHealthCheck(proxies, "", 0, 0, false, nil)
	cp, err := provider.NewCompatibleProvider("compat", proxies, hc)
	if err != nil {
		t.Fatalf("NewCompatibleProvider failed: %v", err)
	}
	defer cp.Close()

	gb := NewGroupBase(GroupBaseOption{
		Name:      "test-group",
		Type:      C.Selector,
		Providers: []P.ProxyProvider{cp},
	})

	delays, err := gb.URLTest(context.Background(), "http://example.com", nil)
	if err != nil {
		t.Fatalf("URLTest failed: %v", err)
	}
	if len(delays) != len(proxies) {
		t.Fatalf("expected %d results, got %d", len(proxies), len(delays))
	}
	if got := peak.Load(); got > urlTestConcurrencyLimit {
		t.Fatalf("peak concurrency %d exceeded limit %d", got, urlTestConcurrencyLimit)
	}
}
