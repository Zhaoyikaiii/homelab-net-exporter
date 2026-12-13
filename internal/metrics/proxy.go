package metrics

import (
	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/cudy"
	"github.com/prometheus/client_golang/prometheus"
)

func proxyDesc(name, help string, labels ...string) *prometheus.Desc {
	return prometheus.NewDesc("cudy_proxy_"+name, help, labels, nil)
}

var proxyDescriptors = map[string]*prometheus.Desc{
	"active":   proxyDesc("active_timestamp_seconds", "Time the selected proxy was observed by Beat.", "node"),
	"up":       proxyDesc("probe_success", "Current node probe successful within 90 seconds."),
	"delay":    proxyDesc("delay_seconds", "Latest successful active proxy delay in seconds, absent on failure."),
	"probed":   proxyDesc("probe_timestamp_seconds", "Unix time of most recent active proxy probe."),
	"count":    proxyDesc("consecutive_failures", "Pending consecutive failures before failover."),
	"cooldown": proxyDesc("cooldown_nodes", "Nodes temporarily excluded by the selector."),
	"failures": proxyDesc("probe_failures_total", "Failed active node health checks since router boot."),
	"switch":   proxyDesc("switches_total", "Selector changes since router boot.", "reason"),
	"switched": proxyDesc("last_switch_timestamp_seconds", "Last automatic node switch time, zero if none recorded."),
	"ranked":   proxyDesc("ranking_timestamp_seconds", "Last completed full proxy ranking."),
	"tier":     proxyDesc("eligible_nodes", "Non-cooled nodes in the latest full ranking.", "tier"),
}

func collectProxy(ch chan<- prometheus.Metric, s cudy.Snapshot) {
	p := s.Proxy
	if p == nil {
		return
	}
	now := s.CollectedAt.Unix()
	gauge := func(k string, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(proxyDescriptors[k], prometheus.GaugeValue, v, labels...)
	}
	gauge("active", float64(now), p.Active)
	gauge("probed", float64(p.Probed))
	ok := p.Probed > 0 && now-p.Probed <= 90 && p.Delay > 0
	gauge("up", boolFloat(ok))
	if ok {
		gauge("delay", float64(p.Delay)/1000)
	}
	gauge("count", float64(p.Count))
	var cooling int
	for _, until := range p.Until {
		if until > now {
			cooling++
		}
	}
	gauge("cooldown", float64(cooling))
	gauge("switched", float64(p.Switched))
	gauge("ranked", float64(p.Ranked))
	if p.Ranked > 0 {
		gauge("tier", float64(p.Preferred), "preferred")
		gauge("tier", float64(p.Reserve), "reserve")
	}
	ch <- prometheus.MustNewConstMetric(proxyDescriptors["failures"], prometheus.CounterValue, float64(p.Failures))
	ch <- prometheus.MustNewConstMetric(proxyDescriptors["switch"], prometheus.CounterValue, float64(p.Failovers), "failover")
	ch <- prometheus.MustNewConstMetric(proxyDescriptors["switch"], prometheus.CounterValue, float64(p.Reranks), "ranking")
}
