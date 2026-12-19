package outboundgroup

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type delayStubProxy struct {
	C.Proxy
	name  string
	alive atomic.Bool
	delay atomic.Uint32
}

func newDelayStubProxy(name string, alive bool, delay uint16) *delayStubProxy {
	p := &delayStubProxy{name: name}
	p.alive.Store(alive)
	p.delay.Store(uint32(delay))
	return p
}

func (p *delayStubProxy) Name() string                       { return p.name }
func (p *delayStubProxy) Type() C.AdapterType                { return C.Shadowsocks }
func (p *delayStubProxy) AliveForTestUrl(url string) bool    { return p.alive.Load() }
func (p *delayStubProxy) LastDelayForTestUrl(url string) uint16 { return uint16(p.delay.Load()) }

func TestURLTestToleranceForFirstProxyAndNoUint16Overflow(t *testing.T) {
	p0 := newDelayStubProxy("node-0", true, 100)
	p1 := newDelayStubProxy("node-1", true, 120)

	hc := provider.NewHealthCheck([]C.Proxy{p0, p1}, "", 0, 0, false, nil)
	cp, err := provider.NewCompatibleProvider("compat", []C.Proxy{p0, p1}, hc)
	if err != nil {
		t.Fatalf("NewCompatibleProvider failed: %v", err)
	}
	defer cp.Close()

	u, err := NewURLTest(
		GroupCommonOption{Name: "auto", URL: "http://example.com"},
		URLTestOption{Tolerance: 50},
		p0,
		[]P.ProxyProvider{cp},
	)
	if err != nil {
		t.Fatalf("NewURLTest failed: %v", err)
	}

	// Initial pick: p0 (100ms < 120ms).
	if got := u.Now(); got != "node-0" {
		t.Fatalf("expected node-0, got %s", got)
	}

	// p1 becomes slightly faster (80ms), within 50ms tolerance of p0 (100ms <= 80+50).
	// Previously fastNotExist stayed true for proxies[0], causing immediate flip to node-1!
	p1.delay.Store(80)
	u.fastSingle.Reset()
	if got := u.Now(); got != "node-0" {
		t.Fatalf("expected node-0 kept within tolerance, got %s", got)
	}

	// All delays at 0xffff (untested/max): 0xffff + 50 must NOT overflow uint16 to 49.
	p0.delay.Store(0xffff)
	p1.delay.Store(0xffff)
	u.fastSingle.Reset()
	if got := u.Now(); got != "node-0" {
		t.Fatalf("expected node-0 without uint16 overflow, got %s", got)
	}
}

func TestOutboundGroupSelectedAndFailedTimesRaceFree(t *testing.T) {
	p0 := newDelayStubProxy("node-0", true, 50)
	p1 := newDelayStubProxy("node-1", true, 60)

	hc := provider.NewHealthCheck([]C.Proxy{p0, p1}, "", 0, 0, false, nil)
	cp, err := provider.NewCompatibleProvider("compat", []C.Proxy{p0, p1}, hc)
	if err != nil {
		t.Fatalf("NewCompatibleProvider failed: %v", err)
	}
	defer cp.Close()

	sel, _ := NewSelector(GroupCommonOption{Name: "sel"}, SelectorOption{DefaultSelected: "node-0"}, p0, []P.ProxyProvider{cp})
	fb, _ := NewFallback(GroupCommonOption{Name: "fb"}, FallbackOption{}, p0, []P.ProxyProvider{cp})
	ut, _ := NewURLTest(GroupCommonOption{Name: "ut"}, URLTestOption{Tolerance: 20}, p0, []P.ProxyProvider{cp})

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				sel.ForceSet("node-1")
				_ = sel.Now()
				sel.ForceSet("node-0")

				fb.ForceSet("node-1")
				_ = fb.Now()
				p1.alive.Store(j%2 == 0)
				_ = fb.Now()

				ut.ForceSet("node-1")
				_ = ut.Now()
				_, _ = ut.MarshalJSON()

				ut.onDialFailed(C.Shadowsocks, errors.New("boom"), func() {})
				ut.onDialSuccess()
				ut.healthCheck()
			}
		}()
	}
	wg.Wait()
}
