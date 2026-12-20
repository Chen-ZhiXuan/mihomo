package sing_tun

import (
	"testing"

	"go4.org/netipx"
)

func TestListenerCloseClearsInternalReferences(t *testing.T) {
	l := &Listener{
		handler:                &ListenerHandler{},
		routeAddressMap:        map[string]*netipx.IPSet{"a": {}},
		routeExcludeAddressMap: map[string]*netipx.IPSet{"b": {}},
		routeAddressSet:        []*netipx.IPSet{{}},
		routeExcludeAddressSet: []*netipx.IPSet{{}},
		dnsServerIp:            []string{"198.18.0.2"},
	}

	if err := l.Close(); err != nil {
		t.Fatalf("Listener.Close failed: %v", err)
	}

	if !l.closed {
		t.Fatalf("expected closed=true")
	}
	if l.handler != nil || l.routeAddressMap != nil || l.routeExcludeAddressMap != nil ||
		l.routeAddressSet != nil || l.routeExcludeAddressSet != nil || l.dnsServerIp != nil {
		t.Fatalf("expected all internal references cleared after Close")
	}
}
