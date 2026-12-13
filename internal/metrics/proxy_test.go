package metrics

import (
	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/cudy"
	"github.com/prometheus/client_golang/prometheus"
	"testing"
	"time"
)

func TestProxySnapshot(t *testing.T) {
	at := time.Unix(2000, 0)
	for _, bad := range []string{"", "{", "{}"} {
		s, err := cudy.ParseProbeOutput("===PROXY===\n"+bad, at)
		if err != nil || s.Proxy != nil {
			t.Fatal("optional telemetry broke probe")
		}
	}
	s, err := cudy.ParseProbeOutput("===PROXY===\n"+`{"active":"A · 美国","delay":205,"probed":1990,"until":{"old":2000,"new":2030},"ranked":1900,"preferred":8,"reserve":4,"failovers":3}`+"\n===BOARD===\n{}", at)
	if err != nil || s.Proxy == nil || s.Proxy.Active != "A · 美国" {
		t.Fatal("parse proxy")
	}
	reg := prometheus.NewPedanticRegistry()
	c := NewCollector(false)
	reg.MustRegister(c)
	for _, tc := range []struct {
		delay, probe int64
		ok           bool
	}{{205, 1990, true}, {0, 1990, false}, {205, 1800, false}} {
		s.Proxy.Delay, s.Proxy.Probed = tc.delay, tc.probe
		c.UpdateCudy(s, time.Second, nil)
		metrics, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		values := map[string]float64{}
		for _, m := range metrics {
			values[m.GetName()] = m.Metric[0].GetGauge().GetValue()
		}
		_, hasDelay := values["cudy_proxy_delay_seconds"]
		if hasDelay != tc.ok || tc.ok && values["cudy_proxy_delay_seconds"] != 0.205 || values["cudy_proxy_probe_success"] != boolFloat(tc.ok) || values["cudy_proxy_cooldown_nodes"] != 1 {
			t.Fatal("unexpected proxy metrics")
		}
	}
}
