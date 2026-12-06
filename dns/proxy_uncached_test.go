package dns

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type rotatingDNSClient struct {
	mu      sync.Mutex
	v4      []netip.Addr
	v6      []netip.Addr
	v4Idx   int
	v6Idx   int
	v4Calls int
	v6Calls int
}

func (c *rotatingDNSClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	resp := new(D.Msg)
	resp.SetReply(m)
	q := m.Question[0]

	switch q.Qtype {
	case D.TypeA:
		c.v4Calls++
		if len(c.v4) > 0 {
			ip := c.v4[c.v4Idx%len(c.v4)]
			c.v4Idx++
			resp.Answer = append(resp.Answer, &D.A{
				Hdr: D.RR_Header{
					Name:   q.Name,
					Rrtype: D.TypeA,
					Class:  D.ClassINET,
					Ttl:    300,
				},
				A: net.IP(ip.AsSlice()),
			})
		}
	case D.TypeAAAA:
		c.v6Calls++
		if len(c.v6) > 0 {
			ip := c.v6[c.v6Idx%len(c.v6)]
			c.v6Idx++
			resp.Answer = append(resp.Answer, &D.AAAA{
				Hdr: D.RR_Header{
					Name:   q.Name,
					Rrtype: D.TypeAAAA,
					Class:  D.ClassINET,
					Ttl:    300,
				},
				AAAA: net.IP(ip.AsSlice()),
			})
		}
	}

	return resp, nil
}

func (c *rotatingDNSClient) Address() string { return "mock://rotating" }

func (c *rotatingDNSClient) ResetConnection() {}

func TestResolverLookupIPUncachedBypassesCache(t *testing.T) {
	v4A := netip.MustParseAddr("198.51.100.1")
	v4B := netip.MustParseAddr("198.51.100.2")
	v4C := netip.MustParseAddr("198.51.100.3")
	v6A := netip.MustParseAddr("2001:db8::1")
	v6B := netip.MustParseAddr("2001:db8::2")

	client := &rotatingDNSClient{
		v4: []netip.Addr{v4A, v4B, v4C},
		v6: []netip.Addr{v6A, v6B},
	}
	r := NewResolverFromClient(client)
	ctx := context.Background()

	// Warm the cache with LookupIPv4: repeated cached lookups should stay on v4A.
	ips, err := r.LookupIPv4(ctx, "proxy.example.com")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{v4A}, ips)

	ips, err = r.LookupIPv4(ctx, "proxy.example.com")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{v4A}, ips)
	assert.Equal(t, 1, client.v4Calls)

	// Uncached lookups must bypass the cache and observe the rotating upstream answers.
	ips, err = r.LookupIPv4Uncached(ctx, "proxy.example.com")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{v4B}, ips)

	ips, err = r.LookupIPv4Uncached(ctx, "proxy.example.com")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{v4C}, ips)
	assert.Equal(t, 3, client.v4Calls)

	// IPv6 uncached lookups also bypass the cache.
	ips, err = r.LookupIPv6(ctx, "proxy.example.com")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{v6A}, ips)

	ips, err = r.LookupIPv6Uncached(ctx, "proxy.example.com")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{v6B}, ips)
	assert.Equal(t, 2, client.v6Calls)

	// Dual-stack uncached lookup collects both A and AAAA bypassing cache.
	ips, err = r.LookupIPUncached(ctx, "proxy.example.com")
	require.NoError(t, err)
	assert.Contains(t, ips, v4A)
	assert.Contains(t, ips, v6A)
	assert.Equal(t, 4, client.v4Calls)
	assert.Equal(t, 3, client.v6Calls)
}

func TestResolverLookupIPUncachedLiteralIPAndInvalid(t *testing.T) {
	ctx := context.Background()

	// Nil and invalid resolvers safely return errors without panicking.
	var nilResolver *Resolver
	for _, r := range []*Resolver{nilResolver, {}} {
		_, err := r.LookupIPUncached(ctx, "proxy.example.com")
		assert.ErrorIs(t, err, resolver.ErrIPNotFound)

		_, err = r.LookupIPv4Uncached(ctx, "proxy.example.com")
		assert.ErrorIs(t, err, resolver.ErrIPNotFound)

		_, err = r.LookupIPv6Uncached(ctx, "proxy.example.com")
		assert.ErrorIs(t, err, resolver.ErrIPNotFound)
	}

	// Valid resolver parses literal IPs without querying upstream.
	client := &rotatingDNSClient{}
	r := NewResolverFromClient(client)

	ips, err := r.LookupIPv4Uncached(ctx, "203.0.113.10")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.10")}, ips)

	_, err = r.LookupIPv6Uncached(ctx, "203.0.113.10")
	assert.ErrorIs(t, err, resolver.ErrIPVersion)

	ips, err = r.LookupIPv6Uncached(ctx, "2001:db8::9")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("2001:db8::9")}, ips)

	_, err = r.LookupIPv4Uncached(ctx, "2001:db8::9")
	assert.ErrorIs(t, err, resolver.ErrIPVersion)

	ips, err = r.LookupIPUncached(ctx, "203.0.113.10")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.10")}, ips)

	ips, err = r.LookupIPUncached(ctx, "2001:db8::9")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("2001:db8::9")}, ips)

	assert.Equal(t, 0, client.v4Calls)
	assert.Equal(t, 0, client.v6Calls)
}

func TestResolverLookupIPUncachedIPv6OnlyAndNotFound(t *testing.T) {
	ctx := context.Background()
	v6 := netip.MustParseAddr("2001:db8::42")

	rV6Only := NewResolverFromClient(&rotatingDNSClient{v6: []netip.Addr{v6}})
	ips, err := rV6Only.LookupIPUncached(ctx, "v6only.example.com")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{v6}, ips)

	rEmpty := NewResolverFromClient(&rotatingDNSClient{})
	_, err = rEmpty.LookupIPUncached(ctx, "nx.example.com")
	assert.ErrorIs(t, err, resolver.ErrIPNotFound)
}
