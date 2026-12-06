package config_test

import (
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/hub/executor"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProxyIPPoolConfigDefaultsAndYAML(t *testing.T) {
	defaults := resolver.DefaultProxyIPPoolConfig()
	assert.True(t, defaults.Enable)
	assert.Equal(t, 8, defaults.SampleCount)
	assert.Equal(t, 1000*time.Millisecond, defaults.SampleInterval)
	assert.Equal(t, 2, defaults.MinPoolSize)
	assert.Equal(t, 16, defaults.MaxPoolSize)
	assert.Equal(t, 1800*time.Second, defaults.IPTTL)
	assert.Equal(t, 2000*time.Millisecond, defaults.ProbeTimeout)
	assert.Equal(t, 3, defaults.ProbeAttempts)
	assert.Equal(t, 30*time.Second, defaults.BaseCooldown)
	assert.Equal(t, 300*time.Second, defaults.MaxCooldown)
	assert.Equal(t, 3, defaults.RaceCount)
	assert.Equal(t, time.Duration(0), defaults.RaceStaggerDelay)

	t.Run("OmittedSectionDefaultsEnabled", func(t *testing.T) {
		cfg, err := config.Parse([]byte("mode: rule\n"))
		require.NoError(t, err)
		assert.Equal(t, defaults, cfg.ProxyIPPool)
	})

	t.Run("EmptyMapDefaultsEnabled", func(t *testing.T) {
		cfg, err := config.Parse([]byte("proxy-ip-pool: {}\n"))
		require.NoError(t, err)
		assert.Equal(t, defaults, cfg.ProxyIPPool)
	})

	t.Run("NullSectionDefaultsEnabled", func(t *testing.T) {
		cfg, err := config.Parse([]byte("proxy-ip-pool:\n"))
		require.NoError(t, err)
		assert.Equal(t, defaults, cfg.ProxyIPPool)
	})

	t.Run("OmittedEnableKeyDefaultsTrue", func(t *testing.T) {
		cfg, err := config.Parse([]byte(`
proxy-ip-pool:
  sample-count: 5
  race-stagger-delay: 120
`))
		require.NoError(t, err)
		expected := defaults
		expected.SampleCount = 5
		expected.RaceStaggerDelay = 120 * time.Millisecond
		assert.Equal(t, expected, cfg.ProxyIPPool)
	})

	t.Run("ExplicitEnableFalseDisablesPool", func(t *testing.T) {
		cfg, err := config.Parse([]byte(`
proxy-ip-pool:
  enable: false
`))
		require.NoError(t, err)
		expected := defaults
		expected.Enable = false
		assert.Equal(t, expected, cfg.ProxyIPPool)
	})

	t.Run("AllCustomFieldsAndUnits", func(t *testing.T) {
		cfg, err := config.Parse([]byte(`
proxy-ip-pool:
  enable: true
  sample-count: 6
  sample-interval: 750
  min-pool-size: 3
  max-pool-size: 20
  ip-ttl: 600
  probe-timeout: 1500
  probe-attempts: 4
  base-cooldown: 15
  max-cooldown: 120
  race-count: 5
  race-stagger-delay: 80
`))
		require.NoError(t, err)
		assert.Equal(t, resolver.ProxyIPPoolConfig{
			Enable:           true,
			SampleCount:      6,
			SampleInterval:   750 * time.Millisecond,
			MinPoolSize:      3,
			MaxPoolSize:      20,
			IPTTL:            600 * time.Second,
			ProbeTimeout:     1500 * time.Millisecond,
			ProbeAttempts:    4,
			BaseCooldown:     15 * time.Second,
			MaxCooldown:      120 * time.Second,
			RaceCount:        5,
			RaceStaggerDelay: 80 * time.Millisecond,
		}, cfg.ProxyIPPool)
	})

	t.Run("NonPositiveValuesNormalized", func(t *testing.T) {
		cfg, err := config.Parse([]byte(`
proxy-ip-pool:
  enable: true
  sample-count: 0
  sample-interval: -10
  min-pool-size: -1
  max-pool-size: 0
  ip-ttl: -5
  probe-timeout: 0
  probe-attempts: -3
  base-cooldown: 0
  max-cooldown: -1
  race-count: 0
  race-stagger-delay: -50
`))
		require.NoError(t, err)
		assert.Equal(t, defaults, cfg.ProxyIPPool)
	})
}

func saveAndRestoreResolvers(t *testing.T) {
	t.Helper()
	origDefault := resolver.DefaultResolver
	origMapper := resolver.DefaultHostMapper
	origService := resolver.DefaultService
	origProxy := resolver.ProxyServerHostResolver
	origDirect := resolver.DirectHostResolver
	origUseSystemHosts := resolver.UseSystemHosts

	t.Cleanup(func() {
		if cur, ok := resolver.ProxyServerHostResolver.(*resolver.ProxyPoolResolver); ok && cur != nil && cur != origProxy {
			cur.Close()
		}
		resolver.DefaultResolver = origDefault
		resolver.DefaultHostMapper = origMapper
		resolver.DefaultService = origService
		resolver.ProxyServerHostResolver = origProxy
		resolver.DirectHostResolver = origDirect
		resolver.UseSystemHosts = origUseSystemHosts
	})
}

func TestExecutorProxyPoolWiringIsolationAndReload(t *testing.T) {
	saveAndRestoreResolvers(t)

	// 1. dns.enable: false + default proxy-ip-pool (enabled) + static & inline provider proxies.
	cfg1, err := config.Parse([]byte(`
mode: rule
profile:
  store-selected: false
dns:
  enable: false
proxies:
  - name: node-domain
    type: socks5
    server: Node-A.Example.COM
    port: 443
  - name: node-ip
    type: socks5
    server: 198.51.100.7
    port: 443
proxy-providers:
  inline-airport:
    type: inline
    payload:
      - name: sub-node
        type: socks5
        server: sub-node.example.com
        port: 8443
`))
	require.NoError(t, err)
	executor.ApplyConfig(cfg1, false)

	pool1, ok := resolver.ProxyServerHostResolver.(*resolver.ProxyPoolResolver)
	require.True(t, ok, "ProxyServerHostResolver should be wrapped in *ProxyPoolResolver when dns.enable is false and pool is enabled")
	require.NotNil(t, pool1)
	assert.True(t, pool1.Enabled())
	assert.True(t, pool1.Invalid())
	assert.Nil(t, resolver.DefaultResolver)
	assert.Nil(t, resolver.DirectHostResolver)

	// Verify proxy host registration from both static proxies and proxy-providers.
	assert.True(t, pool1.IsProxyHost("node-a.example.com"))
	assert.True(t, pool1.IsProxyHost("sub-node.example.com"))
	assert.False(t, pool1.IsProxyHost("198.51.100.7"))
	assert.False(t, pool1.IsProxyHost("baidu.com"))

	// 2. Hot-reload with dns.enable: true and proxy-ip-pool enabled.
	cfg2, err := config.Parse([]byte(`
mode: rule
profile:
  store-selected: false
dns:
  enable: true
  nameserver:
    - 114.114.114.114
  proxy-server-nameserver:
    - 223.5.5.5
  direct-nameserver:
    - 119.29.29.29
proxies:
  - name: node-b
    type: socks5
    server: node-b.example.com
    port: 443
`))
	require.NoError(t, err)
	executor.ApplyConfig(cfg2, false)

	pool2, ok := resolver.ProxyServerHostResolver.(*resolver.ProxyPoolResolver)
	require.True(t, ok, "ProxyServerHostResolver should be wrapped in *ProxyPoolResolver when dns.enable is true")
	require.NotNil(t, pool2)
	assert.NotSame(t, pool1, pool2, "hot-reload should create a fresh ProxyPoolResolver and close the old one")
	assert.True(t, pool2.IsProxyHost("node-b.example.com"))
	assert.False(t, pool2.IsProxyHost("node-a.example.com"))

	// DefaultResolver and DirectHostResolver must NEVER be wrapped in ProxyPoolResolver.
	_, defaultIsPool := resolver.DefaultResolver.(*resolver.ProxyPoolResolver)
	_, directIsPool := resolver.DirectHostResolver.(*resolver.ProxyPoolResolver)
	assert.False(t, defaultIsPool, "DefaultResolver must never be wrapped in ProxyPoolResolver")
	assert.False(t, directIsPool, "DirectHostResolver must never be wrapped in ProxyPoolResolver")
	assert.NotNil(t, resolver.DefaultResolver)
	assert.NotNil(t, resolver.DirectHostResolver)

	// 3. Hot-reload with dns.enable: true and proxy-ip-pool.enable: false.
	cfg3, err := config.Parse([]byte(`
mode: rule
profile:
  store-selected: false
dns:
  enable: true
  nameserver:
    - 114.114.114.114
  proxy-server-nameserver:
    - 223.5.5.5
proxy-ip-pool:
  enable: false
`))
	require.NoError(t, err)
	executor.ApplyConfig(cfg3, false)

	_, proxyIsPool := resolver.ProxyServerHostResolver.(*resolver.ProxyPoolResolver)
	assert.False(t, proxyIsPool, "ProxyServerHostResolver must not be wrapped when proxy-ip-pool.enable is false")
	_, proxyIsDNS := resolver.ProxyServerHostResolver.(*dns.Resolver)
	assert.True(t, proxyIsDNS, "ProxyServerHostResolver should be raw *dns.Resolver when pool is disabled")

	// 4. Hot-reload with dns.enable: false and proxy-ip-pool.enable: false.
	cfg4, err := config.Parse([]byte(`
mode: rule
profile:
  store-selected: false
dns:
  enable: false
proxy-ip-pool:
  enable: false
`))
	require.NoError(t, err)
	executor.ApplyConfig(cfg4, false)

	assert.Nil(t, resolver.ProxyServerHostResolver)
	assert.Nil(t, resolver.DefaultResolver)
	assert.Nil(t, resolver.DirectHostResolver)
}
