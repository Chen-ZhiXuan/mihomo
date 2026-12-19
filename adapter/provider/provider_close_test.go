package provider

import (
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
)

func TestProxyProviderCloseClearsProxiesAndHealthCheck(t *testing.T) {
	p1 := adapter.NewProxy(outbound.NewDirect())
	p2 := adapter.NewProxy(outbound.NewReject())

	hc := NewHealthCheck([]C.Proxy{p1, p2}, "http://example.com/generate_204", 200, 60, false, nil)
	hc.registerHealthCheckTask("http://other.example.com", nil, "direct", 60)

	cp, err := NewCompatibleProvider("compat-test", []C.Proxy{p1, p2}, hc)
	if err != nil {
		t.Fatalf("NewCompatibleProvider failed: %v", err)
	}
	if cp.Count() != 2 {
		t.Fatalf("expected 2 proxies, got %d", cp.Count())
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			_ = cp.Proxies()
			_ = cp.Count()
			hc.check()
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		if err := cp.Close(); err != nil {
			t.Errorf("CompatibleProvider.Close failed: %v", err)
		}
	}()
	wg.Wait()

	if cp.Count() != 0 || cp.Proxies() != nil {
		t.Fatalf("expected CompatibleProvider proxies cleared after Close, count=%d", cp.Count())
	}
	hc.mu.Lock()
	if hc.proxies != nil || hc.extra != nil {
		hc.mu.Unlock()
		t.Fatalf("expected HealthCheck proxies and extra cleared after close")
	}
	hc.mu.Unlock()

	select {
	case <-hc.ctx.Done():
	case <-time.After(time.Second):
		t.Fatalf("expected HealthCheck context canceled on Close")
	}
}
