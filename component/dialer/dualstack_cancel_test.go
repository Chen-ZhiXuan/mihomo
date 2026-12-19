package dialer

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestDualStackDialCancelsLosingFamily(t *testing.T) {
	loserCanceled := make(chan struct{}, 1)
	dialFn := func(ctx context.Context, network string, ips []netip.Addr, port string, opt option) (net.Conn, error) {
		if ips[0].Is4() {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		<-ctx.Done()
		loserCanceled <- struct{}{}
		return nil, ctx.Err()
	}

	ips := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
	}
	conn, err := dualStackDialContext(context.Background(), dialFn, "tcp", ips, "443", option{})
	if err != nil {
		t.Fatalf("dualStackDialContext failed: %v", err)
	}
	_ = conn.Close()

	select {
	case <-loserCanceled:
	case <-time.After(time.Second):
		t.Fatalf("expected losing address family dialer to be canceled immediately after winner returned")
	}
}
