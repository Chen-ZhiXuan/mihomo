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
