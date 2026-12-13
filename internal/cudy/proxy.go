package cudy

// ProxyHealth is optional. The router selector writes one atomic JSON snapshot
// in tmpfs; all timestamps are Unix seconds and counters reset on reboot.
type ProxyHealth struct {
	Active                                                                                   string
	Count, Delay, Probed, Failures, Switched, Failovers, Reranks, Ranked, Preferred, Reserve int64
	Until                                                                                    map[string]int64
}
