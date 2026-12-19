package geodata

import (
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/geodata/router"
)

type countingLoader struct {
	siteCalls atomic.Int32
	ipCalls   atomic.Int32
}

func (l *countingLoader) LoadSiteByPath(filename, list string) ([]*router.Domain, error) {
	l.siteCalls.Add(1)
	return []*router.Domain{
		{Type: router.Domain_Full, Value: "example.com"},
	}, nil
}

func (l *countingLoader) LoadSiteByBytes(geositeBytes []byte, list string) ([]*router.Domain, error) {
	return l.LoadSiteByPath("", list)
}

func (l *countingLoader) LoadIPByPath(filename, country string) ([]*router.CIDR, error) {
	l.ipCalls.Add(1)
	return []*router.CIDR{
		{Ip: []byte{1, 1, 1, 1}, Prefix: 32},
	}, nil
}

func (l *countingLoader) LoadIPByBytes(geoipBytes []byte, country string) ([]*router.CIDR, error) {
	return l.LoadIPByPath("", country)
}

func TestReleaseGeoCacheVsClearCacheEpochs(t *testing.T) {
	loader := &countingLoader{}
	const loaderName = "test-cache-epoch-loader"
	prevLoader := LoaderName()
	prevMatcher := SiteMatcherName()
	RegisterGeoDataLoaderImplementationCreator(loaderName, func() LoaderImplementation {
		return loader
	})
	SetLoader(loaderName)
	SetSiteMatcher("succinct")
	t.Cleanup(func() {
		SetLoader(prevLoader)
		SetSiteMatcher(prevMatcher)
		ReleaseGeoCache()
	})

	ReleaseGeoCache()
	siteEpoch0 := GeoSiteCacheEpoch()
	ipEpoch0 := GeoIPCacheEpoch()

	if _, err := LoadGeoSiteMatcher("test-site"); err != nil {
		t.Fatalf("LoadGeoSiteMatcher failed: %v", err)
	}
	if _, err := LoadGeoSiteMatcher("test-site"); err != nil {
		t.Fatalf("LoadGeoSiteMatcher repeat failed: %v", err)
	}
	if got := loader.siteCalls.Load(); got != 1 {
		t.Fatalf("expected 1 site load with cache hit, got %d", got)
	}

	if _, err := LoadGeoIPMatcher("test-ip"); err != nil {
		t.Fatalf("LoadGeoIPMatcher failed: %v", err)
	}
	if got := loader.ipCalls.Load(); got != 1 {
		t.Fatalf("expected 1 ip load, got %d", got)
	}

	// ReleaseGeoCache drops staging caches without bumping epochs.
	ReleaseGeoCache()
	if GeoSiteCacheEpoch() != siteEpoch0 {
		t.Fatalf("ReleaseGeoCache must not bump geoSiteEpoch: got %d want %d", GeoSiteCacheEpoch(), siteEpoch0)
	}
	if GeoIPCacheEpoch() != ipEpoch0 {
		t.Fatalf("ReleaseGeoCache must not bump geoIPEpoch: got %d want %d", GeoIPCacheEpoch(), ipEpoch0)
	}

	// Next global load must miss the cleared staging cache.
	if _, err := LoadGeoSiteMatcher("test-site"); err != nil {
		t.Fatalf("LoadGeoSiteMatcher after release failed: %v", err)
	}
	if got := loader.siteCalls.Load(); got != 2 {
		t.Fatalf("expected 2 site loads after ReleaseGeoCache, got %d", got)
	}
	if _, err := LoadGeoIPMatcher("test-ip"); err != nil {
		t.Fatalf("LoadGeoIPMatcher after release failed: %v", err)
	}
	if got := loader.ipCalls.Load(); got != 2 {
		t.Fatalf("expected 2 ip loads after ReleaseGeoCache, got %d", got)
	}

	// ClearGeoSiteCache / ClearGeoIPCache must bump epochs.
	ClearGeoSiteCache()
	if GeoSiteCacheEpoch() <= siteEpoch0 {
		t.Fatalf("ClearGeoSiteCache did not bump epoch")
	}
	ClearGeoIPCache()
	if GeoIPCacheEpoch() <= ipEpoch0 {
		t.Fatalf("ClearGeoIPCache did not bump epoch")
	}

	// Switching site matcher algorithm clears staging cache so stale algorithm matchers aren't reused.
	if _, err := LoadGeoSiteMatcher("test-site"); err != nil {
		t.Fatalf("LoadGeoSiteMatcher before SetSiteMatcher failed: %v", err)
	}
	before := loader.siteCalls.Load()
	SetSiteMatcher("mph")
	if _, err := LoadGeoSiteMatcher("test-site"); err != nil {
		t.Fatalf("LoadGeoSiteMatcher after SetSiteMatcher failed: %v", err)
	}
	if got := loader.siteCalls.Load(); got != before+1 {
		t.Fatalf("expected site reload after SetSiteMatcher change, got %d want %d", got, before+1)
	}
}
