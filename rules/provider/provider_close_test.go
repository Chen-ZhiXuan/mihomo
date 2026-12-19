package provider

import (
	"context"
	"encoding/json"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type stubVehicle struct {
	path string
	data []byte
}

func (v *stubVehicle) Type() P.VehicleType { return P.HTTP }
func (v *stubVehicle) Path() string        { return v.path }
func (v *stubVehicle) Url() string         { return "http://example.com/rules.yaml" }
func (v *stubVehicle) Read(ctx context.Context, oldHash utils.HashType) ([]byte, utils.HashType, error) {
	return v.data, utils.MakeHash(v.data), nil
}
func (v *stubVehicle) Write(data []byte) error { return nil }
func (v *stubVehicle) Proxy() string           { return "" }

type stubTunnel struct {
	P.Tunnel
	cb *utils.Callback[P.RuleProvider]
}

func (t *stubTunnel) RuleUpdateCallback() *utils.Callback[P.RuleProvider] { return t.cb }

func TestRuleProvidersCloseReleasesStrategyAndIsRaceSafe(t *testing.T) {
	prev := tunnel
	tunnel = &stubTunnel{cb: utils.NewCallback[P.RuleProvider]()}
	t.Cleanup(func() { tunnel = prev })

	payload := []string{"example.com", "foo.bar"}
	ip := NewInlineProvider("inline-test", P.Domain, payload, nil).(*InlineProvider)
	if ip.Count() != 2 {
		t.Fatalf("expected 2 inline rules, got %d", ip.Count())
	}
	if err := ip.Close(); err != nil {
		t.Fatalf("InlineProvider.Close failed: %v", err)
	}
	if ip.Count() != 0 || ip.Strategy() != nil || ip.payload != nil {
		t.Fatalf("expected InlineProvider strategy and payload cleared after Close")
	}
	if ip.Match(&C.Metadata{Host: "example.com"}, C.RuleMatchHelper{}) {
		t.Fatalf("expected no match after Close")
	}
	if _, err := json.Marshal(ip); err != nil {
		t.Fatalf("MarshalJSON after Close failed: %v", err)
	}

	v := &stubVehicle{
		path: t.TempDir() + "/missing.yaml",
		data: []byte("payload:\n  - '+.example.org'\n  - '+.test.local'\n"),
	}
	rp := NewRuleSetProvider("rs-test", P.Domain, P.YamlRule, time.Hour, v, payload, nil, nil).(*RuleSetProvider)
	if _, _, err := rp.Fetcher.SideUpdate(v.data); err != nil {
		t.Fatalf("SideUpdate failed: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = rp.Count()
			_ = rp.Match(&C.Metadata{Host: "a.example.org"}, C.RuleMatchHelper{})
			_, _ = json.Marshal(rp)
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		var closer io.Closer = rp
		if err := closer.Close(); err != nil {
			t.Errorf("RuleSetProvider.Close failed: %v", err)
		}
	}()
	wg.Wait()

	if rp.Count() != 0 || rp.Strategy() != nil {
		t.Fatalf("expected RuleSetProvider strategy cleared after Close, count=%d", rp.Count())
	}
	if _, same, err := rp.Fetcher.SideUpdate([]byte("payload:\n  - '+.after.close'\n")); err != nil || !same {
		t.Fatalf("expected SideUpdate after Close to be no-op, same=%v err=%v", same, err)
	}
}
