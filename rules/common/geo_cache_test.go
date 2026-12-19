package common

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
)

type dynamicGeoLoader struct {
	siteLoads atomic.Int32
	ipLoads   atomic.Int32
	siteVer   atomic.Int32
	ipVer     atomic.Int32
}

func (l *dynamicGeoLoader) LoadSiteByPath(filename, list string) ([]*router.Domain, error) {
	l.siteLoads.Add(1)
	domain := "v1.example.com"
	if l.siteVer.Load() > 0 {
		domain = "v2.example.com"
	}
	return []*router.Domain{{Type: router.Domain_Full, Value: domain}}, nil
}

func (l *dynamicGeoLoader) LoadSiteByBytes(b []byte, list string) ([]*router.Domain, error) {
	return l.LoadSiteByPath("", list)
}

func (l *dynamicGeoLoader) LoadIPByPath(filename, country string) ([]*router.CIDR, error) {
	l.ipLoads.Add(1)
	ip := []byte{1, 1, 1, 1}
	if l.ipVer.Load() > 0 {
		ip = []byte{2, 2, 2, 2}
	}
	return []*router.CIDR{{Ip: ip, Prefix: 32}}, nil
}

func (l *dynamicGeoLoader) LoadIPByBytes(b []byte, country string) ([]*router.CIDR, error) {
	return l.LoadIPByPath("", country)
}

func TestGeoRulesRetainMatcherAfterReleaseAndReloadOnEpochChange(t *testing.T) {
	loader := &dynamicGeoLoader{}
	const loaderName = "test-geo-rules-cache-loader"
	prevLoader := geodata.LoaderName()
	prevMode := geodata.GeodataMode()
	geodata.RegisterGeoDataLoaderImplementationCreator(loaderName, func() geodata.LoaderImplementation {
		return loader
	})
	geodata.SetLoader(loaderName)
	geodata.SetGeodataMode(true)
	t.Cleanup(func() {
		geodata.SetLoader(prevLoader)
		geodata.SetGeodataMode(prevMode)
		geodata.ReleaseGeoCache()
	})
	geodata.ReleaseGeoCache()

	gs := &GEOSITE{country: "dyn-site", adapter: "DIRECT"}
	gi := &GEOIP{country: "dyn-ip", adapter: "DIRECT"}

	if !gs.MatchDomain("v1.example.com") {
		t.Fatalf("expected v1.example.com to match")
	}
	if !gi.MatchIp(netip.MustParseAddr("1.1.1.1")) {
		t.Fatalf("expected 1.1.1.1 to match")
	}

	// Releasing global staging caches must NOT trigger disk/loader reloads for active rules.
	geodata.ReleaseGeoCache()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if !gs.MatchDomain("v1.example.com") {
					t.Errorf("expected cached v1.example.com match")
				}
				if !gi.MatchIp(netip.MustParseAddr("1.1.1.1")) {
					t.Errorf("expected cached 1.1.1.1 match")
				}
			}
		}()
	}
	wg.Wait()

	if got := loader.siteLoads.Load(); got != 1 {
		t.Fatalf("expected active GEOSITE to keep cached matcher after ReleaseGeoCache, loads=%d", got)
	}
	if got := loader.ipLoads.Load(); got != 1 {
		t.Fatalf("expected active GEOIP to keep cached matcher after ReleaseGeoCache, loads=%d", got)
	}

	// Epoch-bumping clear (Geo DB update) must cause active rules to reload.
	loader.siteVer.Store(1)
	loader.ipVer.Store(1)
	geodata.ClearGeoSiteCache()
	geodata.ClearGeoIPCache()

	if !gs.MatchDomain("v2.example.com") || gs.MatchDomain("v1.example.com") {
		t.Fatalf("expected GEOSITE rule to reload v2 matcher after ClearGeoSiteCache")
	}
	if !gi.MatchIp(netip.MustParseAddr("2.2.2.2")) || gi.MatchIp(netip.MustParseAddr("1.1.1.1")) {
		t.Fatalf("expected GEOIP rule to reload v2 matcher after ClearGeoIPCache")
	}
}
