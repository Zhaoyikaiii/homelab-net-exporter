package metrics

import (
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/cudy"
	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/f50"
)

func TestCollectorGatherCudyAndF50(tst *testing.T) {
	collector := NewCollector(true)
	registry := prometheus.NewRegistry()
	if err := registry.Register(collector); err != nil {
		tst.Fatalf("register collector failed: %v", err)
	}

	cudySnap := cudy.Snapshot{
		CollectedAt: time.Unix(1700000000, 0),
		Board:       cudy.BoardInfo{Model: "Cudy TR3000 256MB v1", Hostname: "OpenWrt", Version: "25.12.5"},
		System:      cudy.SystemInfo{UptimeSeconds: 1200, Load1: 0.25, MemTotalBytes: 256000000, RootTotalBytes: 102400, TmpTotalBytes: 51200},
		CPUStats:    []cudy.CPUStat{{CPU: "all", UserSec: 10, IdleSec: 90}},
		Thermals:    []cudy.ThermalZone{{Zone: "thermal_zone0", Type: "cpu-thermal", TempCelsius: 45.5}},
		Conntrack:   cudy.ConntrackInfo{Count: 64, Max: 16384, HasCount: true, HasMax: true},
		Interfaces:  []cudy.LogicalInterface{{Name: "f50", Device: "eth2", Proto: "dhcp", IPv4: "192.168.0.10", Gateway: "192.168.0.1", Up: true, Available: true, UptimeSeconds: 900, Metric: 10}},
		Devices:     []cudy.NetDevice{{Name: "eth2", Type: "Network device", MAC: "02:00:00:00:00:02", Up: true, Carrier: true, MTU: 1500, SpeedMbps: 1000, Duplex: "full", HasSpeed: true, RxBytes: 1000, TxBytes: 500}},
		Radios:      []cudy.WifiRadio{{Iface: "phy1-ap0", SSID: "HomeLab-5G", Band: "5GHz", Channel: "36", FreqHz: 5.18e9, TxPowerDBm: 20, SignalDBm: -35, NoiseDBm: -92, BitRateBps: 1.2e9, HasSignal: true, HasNoise: true, ClientCount: 1}},
		Stations:    []cudy.WifiStation{{Iface: "phy1-ap0", SSID: "HomeLab-5G", MAC: "02:00:00:00:00:20", IP: "192.168.1.10", Hostname: "Workstation", SignalDBm: -30, RxBytes: 100, TxBytes: 200, Authorized: true}},
		DHCPLeases:  []cudy.DHCPLease{{MAC: "02:00:00:00:00:20", IP: "192.168.1.10", Hostname: "Workstation"}},
		Services:    []cudy.ServiceStatus{{Name: "acc", Running: true, Instances: 1}},
		Pings:       []cudy.PingResult{{Target: "192.168.0.1", Transmitted: 2, Received: 2, LossRatio: 0, MinRTTSeconds: 0.0003, AvgRTTSeconds: 0.0004, MaxRTTSeconds: 0.0005, HasRTT: true}},
		USBDevices: []cudy.USBDevice{
			{BusID: "2-1", VendorID: "19d2", ProductID: "1353", SpeedMbps: 5000, Product: "F50", DevNum: 9, HasDevNum: true},
			{BusID: "1-3", Product: "Legacy device"},
		},
	}
	f50Snap := f50.ParseFields(map[string]string{
		"model_name":           "F50",
		"hardware_version":     "MU300HW1.0",
		"network_provider":     "中国移动",
		"loginfo":              "ok",
		"network_type":         "SA",
		"ppp_status":           "ppp_connected",
		"wan_apn":              "cmnet",
		"Nr_bands":             "41",
		"Nr_pci":               "123",
		"Nr_fcn":               "500000",
		"Nr_cell_id":           "1234567890",
		"nr_rsrp":              "-73",
		"nr_rsrq":              "-5",
		"Nr_snr":               "16",
		"neighbor_cell_info":   `[{"band":"41","earfcn":"500000","pci":"101","rsrp":"-74","rsrq":"-11","sinr":"10"}]`,
		"station_list":         `[{"mac_addr":"02:00:00:00:00:01","hostname":"Phone","ip_addr":"192.168.0.5"}]`,
		"lan_station_list":     `[{"mac_addr":"02:00:00:00:00:02","hostname":"OpenWrt","ip_addr":"192.168.0.10"}]`,
		"performance_mode":     "0",
		"usb_port_switch":      "0",
		"usb_network_protocal": "0",
		"pm_sensor_mdm":        "47.5",
		"realtime_rx_thrpt":    "50000",
	}, time.Unix(1700000000, 0))

	collector.UpdateCudy(cudySnap, 150*time.Millisecond, nil)
	collector.UpdateF50(f50Snap, 80*time.Millisecond, nil)
	collector.UpdateVMPush(120, 40*time.Millisecond, nil)

	families, err := registry.Gather()
	if err != nil {
		tst.Fatalf("Gather failed: %v", err)
	}
	found := make(map[string]bool, len(families))
	for _, family := range families {
		found[family.GetName()] = true
		if family.GetName() == "cudy_usb_device_devnum" {
			if family.GetType() != dto.MetricType_GAUGE || len(family.Metric) != 1 || family.Metric[0].GetGauge().GetValue() != 9 {
				tst.Fatalf("unexpected devnum gauge: %v", family)
			}
			labels := make(map[string]string)
			for _, label := range family.Metric[0].Label {
				labels[label.GetName()] = label.GetValue()
			}
			if !maps.Equal(labels, map[string]string{"bus_id": "2-1", "vendor_id": "19d2", "product_id": "1353", "product": "F50"}) {
				tst.Errorf("unexpected devnum labels: %v", labels)
			}
		}
	}
	for _, expected := range []string{
		"beat_scrape_up",
		"beat_vm_push_up",
		"cudy_board_info",
		"cudy_usb_device_devnum",
		"cudy_network_receive_bytes_total",
		"cudy_wifi_station_signal_dbm",
		"cudy_ping_rtt_avg_seconds",
		"f50_info",
		"f50_authenticated",
		"f50_cell_info",
		"f50_nr5g_rsrp_dbm",
		"f50_nr5g_rsrq_db",
		"f50_nr5g_sinr_db",
		"f50_neighbor_cells",
		"f50_neighbor_cell_rsrp_dbm",
		"f50_lan_clients",
		"f50_client_info",
		"f50_performance_mode",
		"f50_temperature_celsius",
		"f50_realtime_receive_bytes_per_second",
	} {
		if !found[expected] {
			tst.Fatalf("expected metric family %q to be gathered", expected)
		}
	}
}

func TestCollectorUSBLogAcrossScrapes(tst *testing.T) {
	collector := NewCollector(false)
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(collector)
	update := func(sysinfo, log string) {
		tst.Helper()
		snap, err := cudy.ParseProbeOutput("===SYSINFO===\n"+sysinfo+"\n===USBLOG===\n"+log, time.Time{})
		if err != nil {
			tst.Fatal(err)
		}
		collector.UpdateCudy(snap, time.Second, nil)
	}
	want := map[string]float64{
		"disconnect": 0, "fullspeed_boot": 0, "highspeed_enum": 0, "superspeed_enum": 0,
		"cdc_ether_register": 0, "cdc_ether_unregister": 0, "over_current": 0, "under_voltage": 0,
	}
	check := func(fingerprints, lastUptime float64) {
		tst.Helper()
		families, err := registry.Gather()
		if err != nil {
			tst.Fatal(err)
		}
		got := make(map[string]float64)
		gotFingerprints, gotLast := -1.0, -1.0
		for _, family := range families {
			switch family.GetName() {
			case "cudy_usb_kernel_events_total":
				for _, m := range family.Metric {
					if m.Counter == nil || len(m.Label) != 1 || m.Label[0].GetName() != "event" {
						tst.Fatalf("unexpected event counter: %v", m)
					}
					got[m.Label[0].GetValue()] = m.Counter.GetValue()
				}
			case "cudy_usb_reboot_fingerprints_total":
				m := family.Metric[0]
				if m.Counter == nil || len(m.Label) != 0 {
					tst.Fatalf("unexpected fingerprint counter: %v", m)
				}
				gotFingerprints = m.Counter.GetValue()
			case "cudy_usb_last_reboot_kernel_uptime_seconds":
				m := family.Metric[0]
				if m.Gauge == nil || len(m.Label) != 0 {
					tst.Fatalf("unexpected last reboot gauge: %v", m)
				}
				gotLast = m.Gauge.GetValue()
			}
		}
		if !maps.Equal(got, want) || gotFingerprints != fingerprints || gotLast != lastUptime {
			tst.Fatalf("events %v, fingerprints %v, last %v; want %v, %v, %v", got, gotFingerprints, gotLast, want, fingerprints, lastUptime)
		}
	}

	const start = `kern.info kernel: [10.5] usb 4-2: USB disconnect, device number 3
kern.info kernel: [10.5] usb 4-2: USB disconnect, device number 3
kern.info kernel: [10.5] usb 4-3: USB disconnect, device number 5
kern.info kernel: [10.5] usb 6-2: USB disconnect, device number 2
kern.info kernel: [10.5] cdc_ether 4-2:1.0 eth5: unregister 'cdc_ether'
kern.info kernel: [13.0] usb 3-2: new full-speed USB device number 8 using xhci-hcd
kern.info kernel: [17.0] usb 3-2: USB disconnect, device number 8`
	const finish = `kern.info kernel: [25.0] usb 4-2: new SuperSpeed USB device number 4 using xhci-hcd
kern.info kernel: [30.0] usb 4-2: USB disconnect, device number 4
kern.info kernel: [39.0] usb 4-2: new SuperSpeed USB device number 5 using xhci-hcd
kern.info kernel: [40.5] cdc_ether 4-2:1.0 eth5: register 'cdc_ether'
kern.info kernel: [40.6] usb 6-2: new SuperSpeed USB device number 3 using xhci-hcd
kern.info kernel: [40.7] cdc_ether 6-2:1.0 eth6: register 'cdc_ether'
kern.warn kernel: [41.0] hub 3-0:1.0: over-current change on port 2
kern.warn kernel: [42.0] Under-voltage detected!`

	update(`{"uptime":9}`, "")
	check(0, -1)
	update(`{"uptime":18}`, start)
	want["disconnect"], want["fullspeed_boot"], want["cdc_ether_unregister"] = 4, 1, 1
	check(0, -1)
	update(`{"uptime":19}`, start)
	collector.UpdateCudy(cudy.Snapshot{}, time.Second, errors.New("probe failed"))
	check(0, -1)

	// The first stages have rotated out before the registration is sampled.
	// Both CDC buses have a port 2, but only one full-speed boot was observed.
	update(`{"uptime":43}`, finish)
	want["disconnect"], want["superspeed_enum"], want["cdc_ether_register"] = 5, 3, 2
	want["over_current"], want["under_voltage"] = 1, 1
	check(1, 40.5)
	check(1, 40.5) // Gathering the same snapshot for pull and push is read-only.
	update(`{}`, "")
	update(`{"uptime":100}`, start+"\n"+finish)
	check(1, 40.5)

	// A second, incomplete sequence on the old boot must not cross into the new one.
	update(`{"uptime":101}`, `kern.info kernel: [43] usb 4-7: USB disconnect
kern.info kernel: [44] usb 3-7: new full-speed USB device number 2 using xhci-hcd
kern.info kernel: [45] usb 4-7: new SuperSpeed USB device number 6 using xhci-hcd`)
	want["disconnect"]++
	want["fullspeed_boot"]++
	want["superspeed_enum"]++
	update(`{"uptime":0}`, "")
	check(1, -1)
	update(`{"uptime":50}`, start+"\n"+finish+"\nkern.info kernel: [46] cdc_ether 4-7:1.0 eth5: register 'cdc_ether'")
	want["disconnect"] += 5
	want["fullspeed_boot"]++
	want["superspeed_enum"] += 3
	want["cdc_ether_register"] += 3
	want["cdc_ether_unregister"]++
	want["over_current"]++
	want["under_voltage"]++
	check(2, 40.5)
}
