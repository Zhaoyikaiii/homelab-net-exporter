package metrics

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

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
		USBDevices:  []cudy.USBDevice{{BusID: "2-1", VendorID: "19d2", ProductID: "1353", SpeedMbps: 5000, Product: "F50"}},
		Interfaces:  []cudy.LogicalInterface{{Name: "f50", Device: "eth2", Proto: "dhcp", IPv4: "192.168.0.10", Gateway: "192.168.0.1", Up: true, Available: true, UptimeSeconds: 900, Metric: 10}},
		Devices:     []cudy.NetDevice{{Name: "eth2", Type: "Network device", MAC: "02:00:00:00:00:02", Up: true, Carrier: true, MTU: 1500, SpeedMbps: 1000, Duplex: "full", HasSpeed: true, RxBytes: 1000, TxBytes: 500}},
		Radios:      []cudy.WifiRadio{{Iface: "phy1-ap0", SSID: "HomeLab-5G", Band: "5GHz", Channel: "36", FreqHz: 5.18e9, TxPowerDBm: 20, SignalDBm: -35, NoiseDBm: -92, BitRateBps: 1.2e9, HasSignal: true, HasNoise: true, ClientCount: 1}},
		Stations:    []cudy.WifiStation{{Iface: "phy1-ap0", SSID: "HomeLab-5G", MAC: "02:00:00:00:00:20", IP: "192.168.1.10", Hostname: "Workstation", SignalDBm: -30, RxBytes: 100, TxBytes: 200, Authorized: true}},
		DHCPLeases:  []cudy.DHCPLease{{MAC: "02:00:00:00:00:20", IP: "192.168.1.10", Hostname: "Workstation"}},
		Services:    []cudy.ServiceStatus{{Name: "acc", Running: true, Instances: 1}},
		Pings:       []cudy.PingResult{{Target: "192.168.0.1", Transmitted: 2, Received: 2, LossRatio: 0, MinRTTSeconds: 0.0003, AvgRTTSeconds: 0.0004, MaxRTTSeconds: 0.0005, HasRTT: true}},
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
	}
	for _, expected := range []string{
		"beat_scrape_up",
		"beat_vm_push_up",
		"cudy_board_info",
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
