package dns

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/lru"
	"github.com/metacubex/mihomo/component/trie"
	D "github.com/miekg/dns"
)

type closableTestDNSClient struct {
	addr   string
	closed atomic.Int32
	reset  atomic.Int32
}

func (c *closableTestDNSClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	return &D.Msg{}, nil
}
func (c *closableTestDNSClient) Address() string  { return c.addr }
func (c *closableTestDNSClient) ResetConnection() { c.reset.Add(1) }
func (c *closableTestDNSClient) Close() error     { c.closed.Add(1); return nil }

type wrappingTestDNSClient struct {
	inner dnsClient
}

func (w wrappingTestDNSClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	return w.inner.ExchangeContext(ctx, m)
}
func (w wrappingTestDNSClient) Address() string  { return w.inner.Address() }
func (w wrappingTestDNSClient) ResetConnection() { w.inner.ResetConnection() }
func (w wrappingTestDNSClient) Unwrap() dnsClient {
	return w.inner
}

func TestResolversCloseClearsCachesAndClosesWrappedClientsOnce(t *testing.T) {
	shared := &closableTestDNSClient{addr: "shared"}
	policyOnly := &closableTestDNSClient{addr: "policy"}
	defaultClient := &closableTestDNSClient{addr: "default"}

	defCache := lru.New(lru.WithSize[string, *D.Msg](16))
	defCache.SetWithExpire("k", &D.Msg{}, time.Now().Add(time.Minute))

	mainCache := lru.New(lru.WithSize[string, *D.Msg](16))
	mainCache.SetWithExpire("m", &D.Msg{}, time.Now().Add(time.Minute))

	pt := trie.New[[]dnsClient]()
	if err := pt.Insert("example.com", []dnsClient{wrappingTestDNSClient{inner: policyOnly}, shared}); err != nil {
		t.Fatalf("trie insert failed: %v", err)
	}

	rs := Resolvers{
		Resolver: &Resolver{
			main:  []dnsClient{shared, wrappingTestDNSClient{inner: shared}},
			cache: mainCache,
			policy: []dnsPolicy{
				domainTriePolicy{DomainTrie: pt},
			},
			defaultResolver: &Resolver{
				main:  []dnsClient{defaultClient},
				cache: defCache,
			},
		},
	}

	if err := rs.Close(); err != nil {
		t.Fatalf("Resolvers.Close failed: %v", err)
	}

	if shared.closed.Load() != 1 {
		t.Fatalf("expected shared client closed once, got %d", shared.closed.Load())
	}
	if policyOnly.closed.Load() != 1 {
		t.Fatalf("expected policy-only wrapped client closed once, got %d", policyOnly.closed.Load())
	}
	if defaultClient.closed.Load() != 1 {
		t.Fatalf("expected defaultResolver client closed once, got %d", defaultClient.closed.Load())
	}
	if _, _, hit := mainCache.GetWithExpire("m"); hit {
		t.Fatalf("expected main DNS cache cleared")
	}
	if _, _, hit := defCache.GetWithExpire("k"); hit {
		t.Fatalf("expected defaultResolver DNS cache cleared")
	}
}

type blockingTestDNSClient struct {
	calls atomic.Int32
}

func (c *blockingTestDNSClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	c.calls.Add(1)
	<-ctx.Done()
	return nil, ctx.Err()
}
func (c *blockingTestDNSClient) Address() string  { return "blocking" }
func (c *blockingTestDNSClient) ResetConnection() {}

func TestExchangeContextNoRetryStormOnCancelAndCloseCancelsInFlight(t *testing.T) {
	client := &blockingTestDNSClient{}
	r := NewResolverFromClient(client)
	rs := Resolvers{Resolver: r}

	q := &D.Msg{}
	q.SetQuestion("cancel-storm.example.", D.TypeA)

	// Caller cancels immediately: ExchangeContext must NOT spawn a duplicate background fetch.
	callCtx, callCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer callCancel()
	if _, err := r.ExchangeContext(callCtx, q); err == nil {
		t.Fatalf("expected timeout error")
	}

	// Closing the resolver must cancel the in-flight singleflight query immediately.
	if err := rs.Close(); err != nil {
		t.Fatalf("Resolvers.Close failed: %v", err)
	}
	time.Sleep(30 * time.Millisecond)

	if got := client.calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 upstream call (no cancel retry storm), got %d", got)
	}

	// Subsequent query on closed resolver fails immediately without calling upstream.
	if _, err := r.ExchangeContext(context.Background(), q); err == nil {
		t.Fatalf("expected error on closed resolver")
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("expected no upstream call after Close, got %d", got)
	}
}
