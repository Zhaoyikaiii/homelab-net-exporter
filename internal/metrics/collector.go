package metrics

import (
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/cudy"
	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/f50"
)

type scrapeState struct {
	up              bool
	durationSeconds float64
	lastSuccessUnix float64
	errorsTotal     uint64
	hasRun          bool
}

type vmPushState struct {
	configured      bool
	up              bool
	durationSeconds float64
	lastSuccessUnix float64
	errorsTotal     uint64
	lastSamples     int
	hasRun          bool
}

var usbEventTypes = [...]string{
	cudy.USBDisconnect, cudy.USBFullSpeedBoot, cudy.USBHighSpeedEnum, cudy.USBSuperSpeedEnum,
	cudy.USBCDCRegister, cudy.USBCDCUnregister, cudy.USBOverCurrent, cudy.USBUnderVoltage,
}

type usbLogMetrics struct {
	events           [len(usbEventTypes)]uint64
	fingerprints     uint64
	lastRebootUptime float64
	hasLastReboot    bool
}

type usbLogState struct {
	uptime  float64
	seen    map[cudy.USBLogEvent]bool // A true value marks a full-speed boot already counted in a fingerprint.
	history []cudy.USBLogEvent
	metrics usbLogMetrics
}

func (state *usbLogState) update(snap cudy.Snapshot) {
	uptime := snap.System.UptimeSeconds
	if !snap.System.HasUptime && uptime == 0 {
		return // Wait for a valid boot clock before attributing the buffered events.
	}
	if uptime < state.uptime {
		clear(state.seen)
		state.history = nil
		state.metrics.hasLastReboot = false
	}
	state.uptime = uptime
	if state.seen == nil {
		state.seen = make(map[cudy.USBLogEvent]bool)
	}
	for _, event := range snap.USBLogEvents {
		if _, seen := state.seen[event]; seen {
			continue
		}
		idx := slices.Index(usbEventTypes[:], event.EventType)
		if idx < 0 {
			continue
		}
		state.metrics.events[idx]++
		if boot, matched := cudy.MatchUSBReboot(state.history, event); matched && !state.seen[boot] {
			state.seen[boot] = true
			state.metrics.fingerprints++
			state.metrics.lastRebootUptime = event.KernelUptimeSec
			state.metrics.hasLastReboot = true
		}
		state.history = append(state.history, event)
		state.seen[event] = false
	}
	// Retain the replayable log tail and any older stages still in the fingerprint window.
	for len(state.history) > cudy.USBLogLimit && state.history[0].KernelUptimeSec < uptime-cudy.USBRebootWindowSeconds {
		delete(state.seen, state.history[0])
		state.history = state.history[1:]
	}
}

// Collector exposes Cudy, F50, and beat self-health telemetry as Prometheus metrics.
type Collector struct {
	mu           sync.RWMutex
	cudySnapshot cudy.Snapshot
	usbLog       usbLogState
	hasCudy      bool
	f50Snapshot  f50.Snapshot
	hasF50       bool
	scrapes      map[string]*scrapeState
	vmPush       vmPushState

	descScrapeUp          *prometheus.Desc
	descScrapeDuration    *prometheus.Desc
	descScrapeLastSuccess *prometheus.Desc
	descScrapeErrors      *prometheus.Desc
	descVMPushUp          *prometheus.Desc
	descVMPushDuration    *prometheus.Desc
	descVMPushLastSuccess *prometheus.Desc
	descVMPushErrors      *prometheus.Desc
	descVMPushSamples     *prometheus.Desc

	descCudyBoardInfo        *prometheus.Desc
	descCudyUptime           *prometheus.Desc
	descCudyLoad1            *prometheus.Desc
	descCudyLoad5            *prometheus.Desc
	descCudyLoad15           *prometheus.Desc
	descCudyMemTotal         *prometheus.Desc
	descCudyMemFree          *prometheus.Desc
	descCudyMemAvail         *prometheus.Desc
	descCudyMemBuf           *prometheus.Desc
	descCudyMemCached        *prometheus.Desc
	descCudyMemShared        *prometheus.Desc
	descCudyFSTotal          *prometheus.Desc
	descCudyFSUsed           *prometheus.Desc
	descCudyFSFree           *prometheus.Desc
	descCudyFSAvail          *prometheus.Desc
	descCudyCPUSeconds       *prometheus.Desc
	descCudyThermalTemp      *prometheus.Desc
	descCudyConntrackCount   *prometheus.Desc
	descCudyConntrackMax     *prometheus.Desc
	descCudyUSBSpeed         *prometheus.Desc
	descCudyUSBDevNum        *prometheus.Desc
	descCudyUSBKernelEvents  *prometheus.Desc
	descCudyUSBReboots       *prometheus.Desc
	descCudyUSBLastReboot    *prometheus.Desc
	descCudyIfaceInfo        *prometheus.Desc
	descCudyIfaceUp          *prometheus.Desc
	descCudyIfaceAvail       *prometheus.Desc
	descCudyIfaceUptime      *prometheus.Desc
	descCudyIfaceMetric      *prometheus.Desc
	descCudyDevInfo          *prometheus.Desc
	descCudyDevUp            *prometheus.Desc
	descCudyDevCarrier       *prometheus.Desc
	descCudyDevMTU           *prometheus.Desc
	descCudyDevSpeed         *prometheus.Desc
	descCudyNetRxBytes       *prometheus.Desc
	descCudyNetTxBytes       *prometheus.Desc
	descCudyNetRxPackets     *prometheus.Desc
	descCudyNetTxPackets     *prometheus.Desc
	descCudyNetRxErrors      *prometheus.Desc
	descCudyNetTxErrors      *prometheus.Desc
	descCudyNetRxDropped     *prometheus.Desc
	descCudyNetTxDropped     *prometheus.Desc
	descCudyNetCollisions    *prometheus.Desc
	descCudyNetMulticast     *prometheus.Desc
	descCudyRadioInfo        *prometheus.Desc
	descCudyRadioFreq        *prometheus.Desc
	descCudyRadioTxPower     *prometheus.Desc
	descCudyRadioSignal      *prometheus.Desc
	descCudyRadioNoise       *prometheus.Desc
	descCudyRadioBitrate     *prometheus.Desc
	descCudyRadioClients     *prometheus.Desc
	descCudyStaSignal        *prometheus.Desc
	descCudyStaRxBytes       *prometheus.Desc
	descCudyStaTxBytes       *prometheus.Desc
	descCudyStaRxPackets     *prometheus.Desc
	descCudyStaTxPackets     *prometheus.Desc
	descCudyStaRxBitrate     *prometheus.Desc
	descCudyStaTxBitrate     *prometheus.Desc
	descCudyStaAirtimeRx     *prometheus.Desc
	descCudyStaAirtimeTx     *prometheus.Desc
	descCudyStaAuthorized    *prometheus.Desc
	descCudyDHCPLeases       *prometheus.Desc
	descCudyServiceRunning   *prometheus.Desc
	descCudyServiceInstances *prometheus.Desc
	descCudyPingTx           *prometheus.Desc
	descCudyPingRx           *prometheus.Desc
	descCudyPingLoss         *prometheus.Desc
	descCudyPingRTTMin       *prometheus.Desc
	descCudyPingRTTAvg       *prometheus.Desc
	descCudyPingRTTMax       *prometheus.Desc

	descF50Info             *prometheus.Desc
	descF50Authenticated    *prometheus.Desc
	descF50PinStatus        *prometheus.Desc
	descF50PinAttempts      *prometheus.Desc
	descF50PukAttempts      *prometheus.Desc
	descF50PwdAttempts      *prometheus.Desc
	descF50LoginLockSec     *prometheus.Desc
	descF50Connected        *prometheus.Desc
	descF50Roaming          *prometheus.Desc
	descF50CAActive         *prometheus.Desc
	descF50SignalBars       *prometheus.Desc
	descF50PPPDialFailures  *prometheus.Desc
	descF50CellInfo         *prometheus.Desc
	descF50LTERSRP          *prometheus.Desc
	descF50LTERSRQ          *prometheus.Desc
	descF50LTESNR           *prometheus.Desc
	descF50RSSI             *prometheus.Desc
	descF50RSCP             *prometheus.Desc
	descF50ECIO             *prometheus.Desc
	descF50NR5GRSRP         *prometheus.Desc
	descF50NR5GRSRQ         *prometheus.Desc
	descF50NR5GSINR         *prometheus.Desc
	descF50NR5GRSSI         *prometheus.Desc
	descF50NeighborCount    *prometheus.Desc
	descF50NeighborRSRP     *prometheus.Desc
	descF50NeighborRSRQ     *prometheus.Desc
	descF50NeighborSINR     *prometheus.Desc
	descF50RealtimeRxBytes  *prometheus.Desc
	descF50RealtimeTxBytes  *prometheus.Desc
	descF50RealtimeDuration *prometheus.Desc
	descF50RealtimeRxRate   *prometheus.Desc
	descF50RealtimeTxRate   *prometheus.Desc
	descF50MonthlyRxBytes   *prometheus.Desc
	descF50MonthlyTxBytes   *prometheus.Desc
	descF50MonthlyDuration  *prometheus.Desc
	descF50TotalRxBytes     *prometheus.Desc
	descF50TotalTxBytes     *prometheus.Desc
	descF50TotalDuration    *prometheus.Desc
	descF50WifiEnabled      *prometheus.Desc
	descF50WifiClients      *prometheus.Desc
	descF50LANClients       *prometheus.Desc
	descF50ClientInfo       *prometheus.Desc
	descF50PerformanceMode  *prometheus.Desc
	descF50USBPortSwitch    *prometheus.Desc
	descF50USBNetProtocol   *prometheus.Desc
	descF50ThermalTemp      *prometheus.Desc
	descF50ThermalLevel     *prometheus.Desc
}

// NewCollector creates a Collector with all Prometheus metric descriptors initialized.
func NewCollector(vmConfigured bool) *Collector {
	stationLabels := []string{"iface", "ssid", "mac", "ip", "hostname"}
	usbDeviceLabels := []string{"bus_id", "vendor_id", "product_id", "product"}
	return &Collector{
		scrapes: make(map[string]*scrapeState),
		vmPush:  vmPushState{configured: vmConfigured},

		descScrapeUp:          prometheus.NewDesc("beat_scrape_up", "Whether the latest scrape for a target succeeded (1) or failed (0).", []string{"target"}, nil),
		descScrapeDuration:    prometheus.NewDesc("beat_scrape_duration_seconds", "Duration of the latest target scrape in seconds.", []string{"target"}, nil),
		descScrapeLastSuccess: prometheus.NewDesc("beat_scrape_last_success_timestamp_seconds", "Unix timestamp of the last successful target scrape.", []string{"target"}, nil),
		descScrapeErrors:      prometheus.NewDesc("beat_scrape_errors_total", "Total number of failed scrape attempts for a target.", []string{"target"}, nil),
		descVMPushUp:          prometheus.NewDesc("beat_vm_push_up", "Whether the latest push to VictoriaMetrics succeeded (1) or failed (0).", nil, nil),
		descVMPushDuration:    prometheus.NewDesc("beat_vm_push_duration_seconds", "Duration of the latest VictoriaMetrics push in seconds.", nil, nil),
		descVMPushLastSuccess: prometheus.NewDesc("beat_vm_push_last_success_timestamp_seconds", "Unix timestamp of the last successful VictoriaMetrics push.", nil, nil),
		descVMPushErrors:      prometheus.NewDesc("beat_vm_push_errors_total", "Total number of failed VictoriaMetrics push attempts.", nil, nil),
		descVMPushSamples:     prometheus.NewDesc("beat_vm_push_samples_last", "Number of samples sent in the latest VictoriaMetrics push.", nil, nil),

		descCudyBoardInfo:        prometheus.NewDesc("cudy_board_info", "Static hardware and OpenWrt firmware metadata for the Cudy router.", []string{"model", "board_name", "hostname", "kernel", "version", "revision", "target"}, nil),
		descCudyUptime:           prometheus.NewDesc("cudy_uptime_seconds", "Cudy router uptime in seconds.", nil, nil),
		descCudyLoad1:            prometheus.NewDesc("cudy_load1", "Cudy 1-minute load average.", nil, nil),
		descCudyLoad5:            prometheus.NewDesc("cudy_load5", "Cudy 5-minute load average.", nil, nil),
		descCudyLoad15:           prometheus.NewDesc("cudy_load15", "Cudy 15-minute load average.", nil, nil),
		descCudyMemTotal:         prometheus.NewDesc("cudy_memory_total_bytes", "Cudy total RAM in bytes.", nil, nil),
		descCudyMemFree:          prometheus.NewDesc("cudy_memory_free_bytes", "Cudy free RAM in bytes.", nil, nil),
		descCudyMemAvail:         prometheus.NewDesc("cudy_memory_available_bytes", "Cudy available RAM in bytes.", nil, nil),
		descCudyMemBuf:           prometheus.NewDesc("cudy_memory_buffered_bytes", "Cudy buffered RAM in bytes.", nil, nil),
		descCudyMemCached:        prometheus.NewDesc("cudy_memory_cached_bytes", "Cudy cached RAM in bytes.", nil, nil),
		descCudyMemShared:        prometheus.NewDesc("cudy_memory_shared_bytes", "Cudy shared RAM in bytes.", nil, nil),
		descCudyFSTotal:          prometheus.NewDesc("cudy_filesystem_total_bytes", "Cudy filesystem total size in bytes.", []string{"mount"}, nil),
		descCudyFSUsed:           prometheus.NewDesc("cudy_filesystem_used_bytes", "Cudy filesystem used space in bytes.", []string{"mount"}, nil),
		descCudyFSFree:           prometheus.NewDesc("cudy_filesystem_free_bytes", "Cudy filesystem free space in bytes.", []string{"mount"}, nil),
		descCudyFSAvail:          prometheus.NewDesc("cudy_filesystem_avail_bytes", "Cudy filesystem available space in bytes.", []string{"mount"}, nil),
		descCudyCPUSeconds:       prometheus.NewDesc("cudy_cpu_seconds_total", "Cumulative CPU time spent in each mode on Cudy.", []string{"cpu", "mode"}, nil),
		descCudyThermalTemp:      prometheus.NewDesc("cudy_thermal_temperature_celsius", "Cudy thermal zone temperature in degrees Celsius.", []string{"zone", "type"}, nil),
		descCudyConntrackCount:   prometheus.NewDesc("cudy_conntrack_entries", "Current number of netfilter conntrack entries on Cudy.", nil, nil),
		descCudyConntrackMax:     prometheus.NewDesc("cudy_conntrack_max", "Maximum netfilter conntrack entries configured on Cudy.", nil, nil),
		descCudyUSBSpeed:         prometheus.NewDesc("cudy_usb_device_speed_mbps", "Negotiated link speed of an attached USB device in Mbps.", usbDeviceLabels, nil),
		descCudyUSBDevNum:        prometheus.NewDesc("cudy_usb_device_devnum", "Device number assigned by Cudy at USB enumeration.", usbDeviceLabels, nil),
		descCudyUSBKernelEvents:  prometheus.NewDesc("cudy_usb_kernel_events_total", "USB kernel events observed on Cudy by event type.", []string{"event"}, nil),
		descCudyUSBReboots:       prometheus.NewDesc("cudy_usb_reboot_fingerprints_total", "Completed F50-style USB reboot sequences observed on Cudy.", nil, nil),
		descCudyUSBLastReboot:    prometheus.NewDesc("cudy_usb_last_reboot_kernel_uptime_seconds", "Cudy kernel uptime at the final CDC registration of the latest F50-style reboot in this router boot.", nil, nil),
		descCudyIfaceInfo:        prometheus.NewDesc("cudy_interface_info", "Logical netifd interface metadata on Cudy.", []string{"interface", "device", "proto", "ipv4", "gateway"}, nil),
		descCudyIfaceUp:          prometheus.NewDesc("cudy_interface_up", "Whether a Cudy logical interface is up (1) or down (0).", []string{"interface", "device"}, nil),
		descCudyIfaceAvail:       prometheus.NewDesc("cudy_interface_available", "Whether a Cudy logical interface is available (1) or unavailable (0).", []string{"interface", "device"}, nil),
		descCudyIfaceUptime:      prometheus.NewDesc("cudy_interface_uptime_seconds", "Uptime of a Cudy logical interface in seconds.", []string{"interface", "device"}, nil),
		descCudyIfaceMetric:      prometheus.NewDesc("cudy_interface_metric", "Routing metric of a Cudy logical interface.", []string{"interface", "device"}, nil),
		descCudyDevInfo:          prometheus.NewDesc("cudy_network_device_info", "Kernel network device metadata on Cudy.", []string{"device", "type", "mac", "duplex"}, nil),
		descCudyDevUp:            prometheus.NewDesc("cudy_network_device_up", "Whether a Cudy kernel network device is up (1) or down (0).", []string{"device"}, nil),
		descCudyDevCarrier:       prometheus.NewDesc("cudy_network_device_carrier", "Whether a Cudy kernel network device has link carrier (1) or not (0).", []string{"device"}, nil),
		descCudyDevMTU:           prometheus.NewDesc("cudy_network_device_mtu_bytes", "MTU of a Cudy kernel network device in bytes.", []string{"device"}, nil),
		descCudyDevSpeed:         prometheus.NewDesc("cudy_network_device_speed_mbps", "Link speed of a Cudy kernel network device in Mbps.", []string{"device"}, nil),
		descCudyNetRxBytes:       prometheus.NewDesc("cudy_network_receive_bytes_total", "Total bytes received on a Cudy network device.", []string{"device"}, nil),
		descCudyNetTxBytes:       prometheus.NewDesc("cudy_network_transmit_bytes_total", "Total bytes transmitted on a Cudy network device.", []string{"device"}, nil),
		descCudyNetRxPackets:     prometheus.NewDesc("cudy_network_receive_packets_total", "Total packets received on a Cudy network device.", []string{"device"}, nil),
		descCudyNetTxPackets:     prometheus.NewDesc("cudy_network_transmit_packets_total", "Total packets transmitted on a Cudy network device.", []string{"device"}, nil),
		descCudyNetRxErrors:      prometheus.NewDesc("cudy_network_receive_errs_total", "Total receive errors on a Cudy network device.", []string{"device"}, nil),
		descCudyNetTxErrors:      prometheus.NewDesc("cudy_network_transmit_errs_total", "Total transmit errors on a Cudy network device.", []string{"device"}, nil),
		descCudyNetRxDropped:     prometheus.NewDesc("cudy_network_receive_drop_total", "Total dropped receive packets on a Cudy network device.", []string{"device"}, nil),
		descCudyNetTxDropped:     prometheus.NewDesc("cudy_network_transmit_drop_total", "Total dropped transmit packets on a Cudy network device.", []string{"device"}, nil),
		descCudyNetCollisions:    prometheus.NewDesc("cudy_network_collisions_total", "Total collisions on a Cudy network device.", []string{"device"}, nil),
		descCudyNetMulticast:     prometheus.NewDesc("cudy_network_multicast_total", "Total multicast packets on a Cudy network device.", []string{"device"}, nil),
		descCudyRadioInfo:        prometheus.NewDesc("cudy_wifi_radio_info", "Cudy Wi-Fi access point radio metadata.", []string{"iface", "ssid", "bssid", "band", "channel", "hw_mode", "ht_mode"}, nil),
		descCudyRadioFreq:        prometheus.NewDesc("cudy_wifi_radio_frequency_hertz", "Operating frequency of a Cudy Wi-Fi radio in Hertz.", []string{"iface", "band"}, nil),
		descCudyRadioTxPower:     prometheus.NewDesc("cudy_wifi_radio_tx_power_dbm", "Transmit power of a Cudy Wi-Fi radio in dBm.", []string{"iface", "band"}, nil),
		descCudyRadioSignal:      prometheus.NewDesc("cudy_wifi_radio_signal_dbm", "Average signal strength on a Cudy Wi-Fi radio in dBm.", []string{"iface", "band"}, nil),
		descCudyRadioNoise:       prometheus.NewDesc("cudy_wifi_radio_noise_dbm", "Noise floor on a Cudy Wi-Fi radio in dBm.", []string{"iface", "band"}, nil),
		descCudyRadioBitrate:     prometheus.NewDesc("cudy_wifi_radio_bitrate_bps", "Reported bit rate on a Cudy Wi-Fi radio in bits per second.", []string{"iface", "band"}, nil),
		descCudyRadioClients:     prometheus.NewDesc("cudy_wifi_radio_clients", "Number of Wi-Fi clients associated to a Cudy radio.", []string{"iface", "ssid", "band"}, nil),
		descCudyStaSignal:        prometheus.NewDesc("cudy_wifi_station_signal_dbm", "Signal strength of a connected Wi-Fi client in dBm.", stationLabels, nil),
		descCudyStaRxBytes:       prometheus.NewDesc("cudy_wifi_station_receive_bytes_total", "Total bytes received from a connected Wi-Fi client.", stationLabels, nil),
		descCudyStaTxBytes:       prometheus.NewDesc("cudy_wifi_station_transmit_bytes_total", "Total bytes transmitted to a connected Wi-Fi client.", stationLabels, nil),
		descCudyStaRxPackets:     prometheus.NewDesc("cudy_wifi_station_receive_packets_total", "Total packets received from a connected Wi-Fi client.", stationLabels, nil),
		descCudyStaTxPackets:     prometheus.NewDesc("cudy_wifi_station_transmit_packets_total", "Total packets transmitted to a connected Wi-Fi client.", stationLabels, nil),
		descCudyStaRxBitrate:     prometheus.NewDesc("cudy_wifi_station_receive_bitrate_bps", "Current receive link rate from a Wi-Fi client in bits per second.", stationLabels, nil),
		descCudyStaTxBitrate:     prometheus.NewDesc("cudy_wifi_station_transmit_bitrate_bps", "Current transmit link rate to a Wi-Fi client in bits per second.", stationLabels, nil),
		descCudyStaAirtimeRx:     prometheus.NewDesc("cudy_wifi_station_airtime_receive_seconds_total", "Cumulative receive airtime for a Wi-Fi client in seconds.", stationLabels, nil),
		descCudyStaAirtimeTx:     prometheus.NewDesc("cudy_wifi_station_airtime_transmit_seconds_total", "Cumulative transmit airtime for a Wi-Fi client in seconds.", stationLabels, nil),
		descCudyStaAuthorized:    prometheus.NewDesc("cudy_wifi_station_authorized", "Whether a connected Wi-Fi client is authorized (1) or not (0).", stationLabels, nil),
		descCudyDHCPLeases:       prometheus.NewDesc("cudy_dhcp_leases", "Number of active DHCP leases on Cudy.", nil, nil),
		descCudyServiceRunning:   prometheus.NewDesc("cudy_service_running", "Whether a monitored procd service on Cudy is running (1) or stopped (0).", []string{"service"}, nil),
		descCudyServiceInstances: prometheus.NewDesc("cudy_service_instances", "Number of procd service instances reported on Cudy.", []string{"service"}, nil),
		descCudyPingTx:           prometheus.NewDesc("cudy_ping_transmitted_packets", "Packets transmitted in the latest ICMP ping probe from Cudy.", []string{"target"}, nil),
		descCudyPingRx:           prometheus.NewDesc("cudy_ping_received_packets", "Packets received in the latest ICMP ping probe from Cudy.", []string{"target"}, nil),
		descCudyPingLoss:         prometheus.NewDesc("cudy_ping_packet_loss_ratio", "Packet loss ratio (0.0 to 1.0) in the latest ICMP ping probe from Cudy.", []string{"target"}, nil),
		descCudyPingRTTMin:       prometheus.NewDesc("cudy_ping_rtt_min_seconds", "Minimum ICMP round-trip time from Cudy in seconds.", []string{"target"}, nil),
		descCudyPingRTTAvg:       prometheus.NewDesc("cudy_ping_rtt_avg_seconds", "Average ICMP round-trip time from Cudy in seconds.", []string{"target"}, nil),
		descCudyPingRTTMax:       prometheus.NewDesc("cudy_ping_rtt_max_seconds", "Maximum ICMP round-trip time from Cudy in seconds.", []string{"target"}, nil),

		descF50Info:             prometheus.NewDesc("f50_info", "Static hardware, firmware, carrier, and mode metadata for the ZTE F50.", []string{"model", "hardware_version", "provider", "firmware", "cr_version", "web_version", "modem_state", "wan_mode", "network_type"}, nil),
		descF50Authenticated:    prometheus.NewDesc("f50_authenticated", "Whether the F50 scraper has an authenticated WebUI session (1) or public-only access (0).", nil, nil),
		descF50PinStatus:        prometheus.NewDesc("f50_pin_status", "SIM PIN status code reported by the F50.", nil, nil),
		descF50PinAttempts:      prometheus.NewDesc("f50_pin_attempts_remaining", "Remaining SIM PIN entry attempts on the F50.", nil, nil),
		descF50PukAttempts:      prometheus.NewDesc("f50_puk_attempts_remaining", "Remaining SIM PUK entry attempts on the F50.", nil, nil),
		descF50PwdAttempts:      prometheus.NewDesc("f50_password_attempts_remaining", "Remaining WebUI login password attempts before lockout on the F50.", nil, nil),
		descF50LoginLockSec:     prometheus.NewDesc("f50_login_lock_seconds", "Remaining WebUI login lockout duration in seconds on the F50.", nil, nil),
		descF50Connected:        prometheus.NewDesc("f50_connected", "Whether the F50 cellular WAN connection is up (1) or down (0).", nil, nil),
		descF50Roaming:          prometheus.NewDesc("f50_roaming", "Whether the F50 SIM is roaming (1) or on home network (0).", nil, nil),
		descF50CAActive:         prometheus.NewDesc("f50_ca_active", "Whether carrier aggregation is active (1) on the F50.", nil, nil),
		descF50SignalBars:       prometheus.NewDesc("f50_signal_bars", "Cellular signal bar indicator reported by the F50.", nil, nil),
		descF50PPPDialFailures:  prometheus.NewDesc("f50_ppp_dial_failures", "Cellular dial failure counter reported by the F50.", nil, nil),
		descF50CellInfo:         prometheus.NewDesc("f50_cell_info", "Serving cellular band, PCI, cell ID, ARFCN, APN, CA, and WAN IP metadata on the F50.", []string{"network_type", "lte_band", "lte_pci", "lte_cell_id", "nr5g_band", "nr5g_pci", "nr5g_cell_id", "nr5g_arfcn", "ca_status", "apn", "wan_ip", "ipv6_wan_ip"}, nil),
		descF50LTERSRP:          prometheus.NewDesc("f50_lte_rsrp_dbm", "LTE Reference Signal Received Power (RSRP) in dBm on the F50.", nil, nil),
		descF50LTERSRQ:          prometheus.NewDesc("f50_lte_rsrq_db", "LTE Reference Signal Received Quality (RSRQ) in dB on the F50.", nil, nil),
		descF50LTESNR:           prometheus.NewDesc("f50_lte_snr_db", "LTE Signal-to-Noise Ratio (SNR) in dB on the F50.", nil, nil),
		descF50RSSI:             prometheus.NewDesc("f50_rssi_dbm", "Cellular Received Signal Strength Indicator (RSSI) in dBm on the F50.", nil, nil),
		descF50RSCP:             prometheus.NewDesc("f50_rscp_dbm", "Received Signal Code Power (RSCP) in dBm on the F50.", nil, nil),
		descF50ECIO:             prometheus.NewDesc("f50_ecio_db", "Carrier-to-interference ratio (Ec/Io) in dB on the F50.", nil, nil),
		descF50NR5GRSRP:         prometheus.NewDesc("f50_nr5g_rsrp_dbm", "5G NR Reference Signal Received Power (RSRP) in dBm on the F50.", nil, nil),
		descF50NR5GRSRQ:         prometheus.NewDesc("f50_nr5g_rsrq_db", "5G NR Reference Signal Received Quality (RSRQ) in dB on the F50.", nil, nil),
		descF50NR5GSINR:         prometheus.NewDesc("f50_nr5g_sinr_db", "5G NR Signal-to-Interference-plus-Noise Ratio (SINR) in dB on the F50.", nil, nil),
		descF50NR5GRSSI:         prometheus.NewDesc("f50_nr5g_rssi_dbm", "5G NR Received Signal Strength Indicator (RSSI) in dBm on the F50.", nil, nil),
		descF50NeighborCount:    prometheus.NewDesc("f50_neighbor_cells", "Number of detected cellular neighbor cells reported by the F50.", nil, nil),
		descF50NeighborRSRP:     prometheus.NewDesc("f50_neighbor_cell_rsrp_dbm", "Neighbor cell Reference Signal Received Power (RSRP) in dBm on the F50.", []string{"band", "earfcn", "pci"}, nil),
		descF50NeighborRSRQ:     prometheus.NewDesc("f50_neighbor_cell_rsrq_db", "Neighbor cell Reference Signal Received Quality (RSRQ) in dB on the F50.", []string{"band", "earfcn", "pci"}, nil),
		descF50NeighborSINR:     prometheus.NewDesc("f50_neighbor_cell_sinr_db", "Neighbor cell Signal-to-Interference-plus-Noise Ratio (SINR) in dB on the F50.", []string{"band", "earfcn", "pci"}, nil),
		descF50RealtimeRxBytes:  prometheus.NewDesc("f50_realtime_receive_bytes", "Bytes received during the current F50 cellular session.", nil, nil),
		descF50RealtimeTxBytes:  prometheus.NewDesc("f50_realtime_transmit_bytes", "Bytes transmitted during the current F50 cellular session.", nil, nil),
		descF50RealtimeDuration: prometheus.NewDesc("f50_realtime_duration_seconds", "Duration of the current F50 cellular session in seconds.", nil, nil),
		descF50RealtimeRxRate:   prometheus.NewDesc("f50_realtime_receive_bytes_per_second", "Current F50 cellular download rate in bytes per second.", nil, nil),
		descF50RealtimeTxRate:   prometheus.NewDesc("f50_realtime_transmit_bytes_per_second", "Current F50 cellular upload rate in bytes per second.", nil, nil),
		descF50MonthlyRxBytes:   prometheus.NewDesc("f50_monthly_receive_bytes", "Monthly cellular bytes received reported by the F50.", nil, nil),
		descF50MonthlyTxBytes:   prometheus.NewDesc("f50_monthly_transmit_bytes", "Monthly cellular bytes transmitted reported by the F50.", nil, nil),
		descF50MonthlyDuration:  prometheus.NewDesc("f50_monthly_duration_seconds", "Monthly cellular connected duration in seconds on the F50.", nil, nil),
		descF50TotalRxBytes:     prometheus.NewDesc("f50_total_receive_bytes", "Total cellular bytes received reported by the F50.", nil, nil),
		descF50TotalTxBytes:     prometheus.NewDesc("f50_total_transmit_bytes", "Total cellular bytes transmitted reported by the F50.", nil, nil),
		descF50TotalDuration:    prometheus.NewDesc("f50_total_duration_seconds", "Total cellular connected duration in seconds on the F50.", nil, nil),
		descF50WifiEnabled:      prometheus.NewDesc("f50_wifi_enabled", "Whether onboard Wi-Fi is enabled (1) or disabled (0) on the F50.", nil, nil),
		descF50WifiClients:      prometheus.NewDesc("f50_wifi_clients", "Number of Wi-Fi clients attached directly to the F50.", []string{"band"}, nil),
		descF50LANClients:       prometheus.NewDesc("f50_lan_clients", "Number of USB/LAN clients attached directly to the F50.", nil, nil),
		descF50ClientInfo:       prometheus.NewDesc("f50_client_info", "Wi-Fi and USB/LAN client metadata attached directly to the F50.", []string{"access_type", "mac", "ip", "hostname"}, nil),
		descF50PerformanceMode:  prometheus.NewDesc("f50_performance_mode", "Whether F50 performance mode is enabled (1) or standard (0).", nil, nil),
		descF50USBPortSwitch:    prometheus.NewDesc("f50_usb_port_switch", "F50 USB port switch state reported by WebUI.", nil, nil),
		descF50USBNetProtocol:   prometheus.NewDesc("f50_usb_network_protocol", "F50 USB network protocol mode reported by WebUI.", nil, nil),
		descF50ThermalTemp:      prometheus.NewDesc("f50_temperature_celsius", "Temperature sensor reading on the F50 in degrees Celsius.", []string{"sensor"}, nil),
		descF50ThermalLevel:     prometheus.NewDesc("f50_thermal_level", "Thermal control or throttling level on the F50.", []string{"sensor"}, nil),
	}
}

// UpdateCudy stores the latest Cudy snapshot and scrape health status.
func (collector *Collector) UpdateCudy(snapshot cudy.Snapshot, duration time.Duration, err error) {
	collector.mu.Lock()
	defer collector.mu.Unlock()

	state := collector.ensureScrapeState("cudy")
	state.hasRun = true
	state.durationSeconds = duration.Seconds()
	if err != nil {
		state.up = false
		state.errorsTotal++
		return
	}
	state.up = true
	state.lastSuccessUnix = float64(snapshot.CollectedAt.UnixNano()) / 1e9
	collector.usbLog.update(snapshot)
	collector.cudySnapshot = snapshot
	collector.hasCudy = true
}

// UpdateF50 stores the latest F50 snapshot and scrape health status.
func (collector *Collector) UpdateF50(snapshot f50.Snapshot, duration time.Duration, err error) {
	collector.mu.Lock()
	defer collector.mu.Unlock()

	state := collector.ensureScrapeState("f50")
	state.hasRun = true
	state.durationSeconds = duration.Seconds()
	if snapshot.Device.ModelName != "" || snapshot.Device.ModemMainState != "" {
		collector.f50Snapshot = snapshot
		collector.hasF50 = true
	}
	if err != nil {
		state.up = false
		state.errorsTotal++
		return
	}
	state.up = true
	state.lastSuccessUnix = float64(snapshot.CollectedAt.UnixNano()) / 1e9
	collector.f50Snapshot = snapshot
	collector.hasF50 = true
}

// UpdateVMPush records the outcome of pushing metrics to VictoriaMetrics.
func (collector *Collector) UpdateVMPush(samples int, duration time.Duration, err error) {
	collector.mu.Lock()
	defer collector.mu.Unlock()

	collector.vmPush.configured = true
	collector.vmPush.hasRun = true
	collector.vmPush.durationSeconds = duration.Seconds()
	collector.vmPush.lastSamples = samples
	if err != nil {
		collector.vmPush.up = false
		collector.vmPush.errorsTotal++
		return
	}
	collector.vmPush.up = true
	collector.vmPush.lastSuccessUnix = float64(time.Now().UnixNano()) / 1e9
}

// Describe sends all static metric descriptors to Prometheus.
func (collector *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, desc := range proxyDescriptors {
		ch <- desc
	}
	for _, desc := range []*prometheus.Desc{
		collector.descScrapeUp, collector.descScrapeDuration, collector.descScrapeLastSuccess, collector.descScrapeErrors,
		collector.descVMPushUp, collector.descVMPushDuration, collector.descVMPushLastSuccess, collector.descVMPushErrors, collector.descVMPushSamples,
		collector.descCudyBoardInfo, collector.descCudyUptime, collector.descCudyLoad1, collector.descCudyLoad5, collector.descCudyLoad15,
		collector.descCudyMemTotal, collector.descCudyMemFree, collector.descCudyMemAvail, collector.descCudyMemBuf, collector.descCudyMemCached, collector.descCudyMemShared,
		collector.descCudyFSTotal, collector.descCudyFSUsed, collector.descCudyFSFree, collector.descCudyFSAvail,
		collector.descCudyCPUSeconds, collector.descCudyThermalTemp, collector.descCudyConntrackCount, collector.descCudyConntrackMax,
		collector.descCudyUSBSpeed, collector.descCudyUSBDevNum, collector.descCudyUSBKernelEvents, collector.descCudyUSBReboots, collector.descCudyUSBLastReboot,
		collector.descCudyIfaceInfo, collector.descCudyIfaceUp, collector.descCudyIfaceAvail, collector.descCudyIfaceUptime, collector.descCudyIfaceMetric,
		collector.descCudyDevInfo, collector.descCudyDevUp, collector.descCudyDevCarrier, collector.descCudyDevMTU, collector.descCudyDevSpeed,
		collector.descCudyNetRxBytes, collector.descCudyNetTxBytes, collector.descCudyNetRxPackets, collector.descCudyNetTxPackets,
		collector.descCudyNetRxErrors, collector.descCudyNetTxErrors, collector.descCudyNetRxDropped, collector.descCudyNetTxDropped,
		collector.descCudyNetCollisions, collector.descCudyNetMulticast,
		collector.descCudyRadioInfo, collector.descCudyRadioFreq, collector.descCudyRadioTxPower, collector.descCudyRadioSignal, collector.descCudyRadioNoise, collector.descCudyRadioBitrate, collector.descCudyRadioClients,
		collector.descCudyStaSignal, collector.descCudyStaRxBytes, collector.descCudyStaTxBytes, collector.descCudyStaRxPackets, collector.descCudyStaTxPackets,
		collector.descCudyStaRxBitrate, collector.descCudyStaTxBitrate, collector.descCudyStaAirtimeRx, collector.descCudyStaAirtimeTx, collector.descCudyStaAuthorized,
		collector.descCudyDHCPLeases, collector.descCudyServiceRunning, collector.descCudyServiceInstances,
		collector.descCudyPingTx, collector.descCudyPingRx, collector.descCudyPingLoss, collector.descCudyPingRTTMin, collector.descCudyPingRTTAvg, collector.descCudyPingRTTMax,
		collector.descF50Info, collector.descF50Authenticated, collector.descF50PinStatus, collector.descF50PinAttempts, collector.descF50PukAttempts, collector.descF50PwdAttempts, collector.descF50LoginLockSec,
		collector.descF50Connected, collector.descF50Roaming, collector.descF50CAActive, collector.descF50SignalBars, collector.descF50PPPDialFailures,
		collector.descF50CellInfo, collector.descF50LTERSRP, collector.descF50LTERSRQ, collector.descF50LTESNR, collector.descF50RSSI, collector.descF50RSCP, collector.descF50ECIO,
		collector.descF50NR5GRSRP, collector.descF50NR5GRSRQ, collector.descF50NR5GSINR, collector.descF50NR5GRSSI,
		collector.descF50NeighborCount, collector.descF50NeighborRSRP, collector.descF50NeighborRSRQ, collector.descF50NeighborSINR,
		collector.descF50RealtimeRxBytes, collector.descF50RealtimeTxBytes, collector.descF50RealtimeDuration, collector.descF50RealtimeRxRate, collector.descF50RealtimeTxRate,
		collector.descF50MonthlyRxBytes, collector.descF50MonthlyTxBytes, collector.descF50MonthlyDuration,
		descOrSkip(collector.descF50TotalRxBytes), descOrSkip(collector.descF50TotalTxBytes), descOrSkip(collector.descF50TotalDuration),
		collector.descF50WifiEnabled, collector.descF50WifiClients, collector.descF50LANClients, collector.descF50ClientInfo,
		collector.descF50PerformanceMode, collector.descF50USBPortSwitch, collector.descF50USBNetProtocol,
		collector.descF50ThermalTemp, collector.descF50ThermalLevel,
	} {
		if desc != nil {
			ch <- desc
		}
	}
}

func descOrSkip(desc *prometheus.Desc) *prometheus.Desc {
	return desc
}

// Collect emits the latest snapshots and collector health metrics to Prometheus.
func (collector *Collector) Collect(ch chan<- prometheus.Metric) {
	collector.mu.RLock()
	cudySnap := collector.cudySnapshot
	usbMetrics := collector.usbLog.metrics
	hasCudy := collector.hasCudy
	f50Snap := collector.f50Snapshot
	hasF50 := collector.hasF50
	vmState := collector.vmPush
	scrapeCopy := make(map[string]scrapeState, len(collector.scrapes))
	for target, state := range collector.scrapes {
		scrapeCopy[target] = *state
	}
	collector.mu.RUnlock()

	for target, state := range scrapeCopy {
		if !state.hasRun {
			continue
		}
		ch <- prometheus.MustNewConstMetric(collector.descScrapeUp, prometheus.GaugeValue, boolFloat(state.up), target)
		ch <- prometheus.MustNewConstMetric(collector.descScrapeDuration, prometheus.GaugeValue, state.durationSeconds, target)
		ch <- prometheus.MustNewConstMetric(collector.descScrapeErrors, prometheus.CounterValue, float64(state.errorsTotal), target)
		if state.lastSuccessUnix > 0 {
			ch <- prometheus.MustNewConstMetric(collector.descScrapeLastSuccess, prometheus.GaugeValue, state.lastSuccessUnix, target)
		}
	}

	if vmState.configured && vmState.hasRun {
		ch <- prometheus.MustNewConstMetric(collector.descVMPushUp, prometheus.GaugeValue, boolFloat(vmState.up))
		ch <- prometheus.MustNewConstMetric(collector.descVMPushDuration, prometheus.GaugeValue, vmState.durationSeconds)
		ch <- prometheus.MustNewConstMetric(collector.descVMPushErrors, prometheus.CounterValue, float64(vmState.errorsTotal))
		ch <- prometheus.MustNewConstMetric(collector.descVMPushSamples, prometheus.GaugeValue, float64(vmState.lastSamples))
		if vmState.lastSuccessUnix > 0 {
			ch <- prometheus.MustNewConstMetric(collector.descVMPushLastSuccess, prometheus.GaugeValue, vmState.lastSuccessUnix)
		}
	}

	if hasCudy {
		collector.collectCudy(ch, cudySnap, usbMetrics)
	}
	if hasF50 {
		collector.collectF50(ch, f50Snap)
	}
}

func (collector *Collector) collectCudy(ch chan<- prometheus.Metric, snap cudy.Snapshot, usbMetrics usbLogMetrics) {
	collectProxy(ch, snap)
	board := snap.Board
	if board.Model != "" || board.Hostname != "" || board.Version != "" {
		ch <- prometheus.MustNewConstMetric(collector.descCudyBoardInfo, prometheus.GaugeValue, 1, board.Model, board.BoardName, board.Hostname, board.Kernel, board.Version, board.Revision, board.Target)
	}

	sys := snap.System
	ch <- prometheus.MustNewConstMetric(collector.descCudyUptime, prometheus.GaugeValue, sys.UptimeSeconds)
	ch <- prometheus.MustNewConstMetric(collector.descCudyLoad1, prometheus.GaugeValue, sys.Load1)
	ch <- prometheus.MustNewConstMetric(collector.descCudyLoad5, prometheus.GaugeValue, sys.Load5)
	ch <- prometheus.MustNewConstMetric(collector.descCudyLoad15, prometheus.GaugeValue, sys.Load15)
	ch <- prometheus.MustNewConstMetric(collector.descCudyMemTotal, prometheus.GaugeValue, sys.MemTotalBytes)
	ch <- prometheus.MustNewConstMetric(collector.descCudyMemFree, prometheus.GaugeValue, sys.MemFreeBytes)
	ch <- prometheus.MustNewConstMetric(collector.descCudyMemAvail, prometheus.GaugeValue, sys.MemAvailBytes)
	ch <- prometheus.MustNewConstMetric(collector.descCudyMemBuf, prometheus.GaugeValue, sys.MemBufBytes)
	ch <- prometheus.MustNewConstMetric(collector.descCudyMemCached, prometheus.GaugeValue, sys.MemCachedBytes)
	ch <- prometheus.MustNewConstMetric(collector.descCudyMemShared, prometheus.GaugeValue, sys.MemSharedBytes)

	if sys.RootTotalBytes > 0 {
		ch <- prometheus.MustNewConstMetric(collector.descCudyFSTotal, prometheus.GaugeValue, sys.RootTotalBytes, "root")
		ch <- prometheus.MustNewConstMetric(collector.descCudyFSUsed, prometheus.GaugeValue, sys.RootUsedBytes, "root")
		ch <- prometheus.MustNewConstMetric(collector.descCudyFSFree, prometheus.GaugeValue, sys.RootFreeBytes, "root")
		ch <- prometheus.MustNewConstMetric(collector.descCudyFSAvail, prometheus.GaugeValue, sys.RootAvailBytes, "root")
	}
	if sys.TmpTotalBytes > 0 {
		ch <- prometheus.MustNewConstMetric(collector.descCudyFSTotal, prometheus.GaugeValue, sys.TmpTotalBytes, "tmp")
		ch <- prometheus.MustNewConstMetric(collector.descCudyFSUsed, prometheus.GaugeValue, sys.TmpUsedBytes, "tmp")
		ch <- prometheus.MustNewConstMetric(collector.descCudyFSFree, prometheus.GaugeValue, sys.TmpFreeBytes, "tmp")
		ch <- prometheus.MustNewConstMetric(collector.descCudyFSAvail, prometheus.GaugeValue, sys.TmpAvailBytes, "tmp")
	}

	seenCPU := make(map[string]struct{}, len(snap.CPUStats))
	for _, cpu := range snap.CPUStats {
		if _, dup := seenCPU[cpu.CPU]; dup {
			continue
		}
		seenCPU[cpu.CPU] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descCudyCPUSeconds, prometheus.CounterValue, cpu.UserSec, cpu.CPU, "user")
		ch <- prometheus.MustNewConstMetric(collector.descCudyCPUSeconds, prometheus.CounterValue, cpu.NiceSec, cpu.CPU, "nice")
		ch <- prometheus.MustNewConstMetric(collector.descCudyCPUSeconds, prometheus.CounterValue, cpu.SystemSec, cpu.CPU, "system")
		ch <- prometheus.MustNewConstMetric(collector.descCudyCPUSeconds, prometheus.CounterValue, cpu.IdleSec, cpu.CPU, "idle")
		ch <- prometheus.MustNewConstMetric(collector.descCudyCPUSeconds, prometheus.CounterValue, cpu.IowaitSec, cpu.CPU, "iowait")
		ch <- prometheus.MustNewConstMetric(collector.descCudyCPUSeconds, prometheus.CounterValue, cpu.IRQSec, cpu.CPU, "irq")
		ch <- prometheus.MustNewConstMetric(collector.descCudyCPUSeconds, prometheus.CounterValue, cpu.SoftIRQSec, cpu.CPU, "softirq")
	}

	seenZone := make(map[string]struct{}, len(snap.Thermals))
	for _, zone := range snap.Thermals {
		key := zone.Zone + "|" + zone.Type
		if _, dup := seenZone[key]; dup {
			continue
		}
		seenZone[key] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descCudyThermalTemp, prometheus.GaugeValue, zone.TempCelsius, zone.Zone, zone.Type)
	}

	if snap.Conntrack.HasCount {
		ch <- prometheus.MustNewConstMetric(collector.descCudyConntrackCount, prometheus.GaugeValue, snap.Conntrack.Count)
	}
	if snap.Conntrack.HasMax {
		ch <- prometheus.MustNewConstMetric(collector.descCudyConntrackMax, prometheus.GaugeValue, snap.Conntrack.Max)
	}

	seenUSB := make(map[string]struct{}, len(snap.USBDevices))
	for _, usbDev := range snap.USBDevices {
		if _, dup := seenUSB[usbDev.BusID]; dup {
			continue
		}
		seenUSB[usbDev.BusID] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descCudyUSBSpeed, prometheus.GaugeValue, usbDev.SpeedMbps, usbDev.BusID, usbDev.VendorID, usbDev.ProductID, usbDev.Product)
		if usbDev.HasDevNum {
			ch <- prometheus.MustNewConstMetric(collector.descCudyUSBDevNum, prometheus.GaugeValue, usbDev.DevNum, usbDev.BusID, usbDev.VendorID, usbDev.ProductID, usbDev.Product)
		}
	}
	for idx, count := range usbMetrics.events {
		ch <- prometheus.MustNewConstMetric(collector.descCudyUSBKernelEvents, prometheus.CounterValue, float64(count), usbEventTypes[idx])
	}
	ch <- prometheus.MustNewConstMetric(collector.descCudyUSBReboots, prometheus.CounterValue, float64(usbMetrics.fingerprints))
	if usbMetrics.hasLastReboot {
		ch <- prometheus.MustNewConstMetric(collector.descCudyUSBLastReboot, prometheus.GaugeValue, usbMetrics.lastRebootUptime)
	}

	seenIface := make(map[string]struct{}, len(snap.Interfaces))
	for _, iface := range snap.Interfaces {
		key := iface.Name + "|" + iface.Device
		if _, dup := seenIface[key]; dup {
			continue
		}
		seenIface[key] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descCudyIfaceInfo, prometheus.GaugeValue, 1, iface.Name, iface.Device, iface.Proto, iface.IPv4, iface.Gateway)
		ch <- prometheus.MustNewConstMetric(collector.descCudyIfaceUp, prometheus.GaugeValue, boolFloat(iface.Up), iface.Name, iface.Device)
		ch <- prometheus.MustNewConstMetric(collector.descCudyIfaceAvail, prometheus.GaugeValue, boolFloat(iface.Available), iface.Name, iface.Device)
		ch <- prometheus.MustNewConstMetric(collector.descCudyIfaceUptime, prometheus.GaugeValue, iface.UptimeSeconds, iface.Name, iface.Device)
		ch <- prometheus.MustNewConstMetric(collector.descCudyIfaceMetric, prometheus.GaugeValue, iface.Metric, iface.Name, iface.Device)
	}

	seenDev := make(map[string]struct{}, len(snap.Devices))
	for _, dev := range snap.Devices {
		if _, dup := seenDev[dev.Name]; dup {
			continue
		}
		seenDev[dev.Name] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descCudyDevInfo, prometheus.GaugeValue, 1, dev.Name, dev.Type, dev.MAC, dev.Duplex)
		ch <- prometheus.MustNewConstMetric(collector.descCudyDevUp, prometheus.GaugeValue, boolFloat(dev.Up), dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyDevCarrier, prometheus.GaugeValue, boolFloat(dev.Carrier), dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyDevMTU, prometheus.GaugeValue, dev.MTU, dev.Name)
		if dev.HasSpeed {
			ch <- prometheus.MustNewConstMetric(collector.descCudyDevSpeed, prometheus.GaugeValue, dev.SpeedMbps, dev.Name)
		}
		ch <- prometheus.MustNewConstMetric(collector.descCudyNetRxBytes, prometheus.CounterValue, dev.RxBytes, dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyNetTxBytes, prometheus.CounterValue, dev.TxBytes, dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyNetRxPackets, prometheus.CounterValue, dev.RxPackets, dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyNetTxPackets, prometheus.CounterValue, dev.TxPackets, dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyNetRxErrors, prometheus.CounterValue, dev.RxErrors, dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyNetTxErrors, prometheus.CounterValue, dev.TxErrors, dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyNetRxDropped, prometheus.CounterValue, dev.RxDropped, dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyNetTxDropped, prometheus.CounterValue, dev.TxDropped, dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyNetCollisions, prometheus.CounterValue, dev.Collisions, dev.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyNetMulticast, prometheus.CounterValue, dev.Multicast, dev.Name)
	}

	seenRadio := make(map[string]struct{}, len(snap.Radios))
	for _, radio := range snap.Radios {
		if _, dup := seenRadio[radio.Iface]; dup {
			continue
		}
		seenRadio[radio.Iface] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descCudyRadioInfo, prometheus.GaugeValue, 1, radio.Iface, radio.SSID, radio.BSSID, radio.Band, radio.Channel, radio.HWMode, radio.HTMode)
		if radio.FreqHz > 0 {
			ch <- prometheus.MustNewConstMetric(collector.descCudyRadioFreq, prometheus.GaugeValue, radio.FreqHz, radio.Iface, radio.Band)
		}
		ch <- prometheus.MustNewConstMetric(collector.descCudyRadioTxPower, prometheus.GaugeValue, radio.TxPowerDBm, radio.Iface, radio.Band)
		if radio.HasSignal {
			ch <- prometheus.MustNewConstMetric(collector.descCudyRadioSignal, prometheus.GaugeValue, radio.SignalDBm, radio.Iface, radio.Band)
		}
		if radio.HasNoise {
			ch <- prometheus.MustNewConstMetric(collector.descCudyRadioNoise, prometheus.GaugeValue, radio.NoiseDBm, radio.Iface, radio.Band)
		}
		if radio.BitRateBps > 0 {
			ch <- prometheus.MustNewConstMetric(collector.descCudyRadioBitrate, prometheus.GaugeValue, radio.BitRateBps, radio.Iface, radio.Band)
		}
		ch <- prometheus.MustNewConstMetric(collector.descCudyRadioClients, prometheus.GaugeValue, float64(radio.ClientCount), radio.Iface, radio.SSID, radio.Band)
	}

	seenStation := make(map[string]struct{}, len(snap.Stations))
	for _, sta := range snap.Stations {
		key := sta.Iface + "|" + sta.MAC
		if _, dup := seenStation[key]; dup {
			continue
		}
		seenStation[key] = struct{}{}
		labels := []string{sta.Iface, sta.SSID, sta.MAC, sta.IP, sta.Hostname}
		ch <- prometheus.MustNewConstMetric(collector.descCudyStaSignal, prometheus.GaugeValue, sta.SignalDBm, labels...)
		ch <- prometheus.MustNewConstMetric(collector.descCudyStaRxBytes, prometheus.CounterValue, sta.RxBytes, labels...)
		ch <- prometheus.MustNewConstMetric(collector.descCudyStaTxBytes, prometheus.CounterValue, sta.TxBytes, labels...)
		ch <- prometheus.MustNewConstMetric(collector.descCudyStaRxPackets, prometheus.CounterValue, sta.RxPackets, labels...)
		ch <- prometheus.MustNewConstMetric(collector.descCudyStaTxPackets, prometheus.CounterValue, sta.TxPackets, labels...)
		ch <- prometheus.MustNewConstMetric(collector.descCudyStaRxBitrate, prometheus.GaugeValue, sta.RxRateBps, labels...)
		ch <- prometheus.MustNewConstMetric(collector.descCudyStaTxBitrate, prometheus.GaugeValue, sta.TxRateBps, labels...)
		ch <- prometheus.MustNewConstMetric(collector.descCudyStaAirtimeRx, prometheus.CounterValue, sta.AirtimeRxSec, labels...)
		ch <- prometheus.MustNewConstMetric(collector.descCudyStaAirtimeTx, prometheus.CounterValue, sta.AirtimeTxSec, labels...)
		ch <- prometheus.MustNewConstMetric(collector.descCudyStaAuthorized, prometheus.GaugeValue, boolFloat(sta.Authorized), labels...)
	}

	ch <- prometheus.MustNewConstMetric(collector.descCudyDHCPLeases, prometheus.GaugeValue, float64(len(snap.DHCPLeases)))

	seenSvc := make(map[string]struct{}, len(snap.Services))
	for _, svc := range snap.Services {
		if _, dup := seenSvc[svc.Name]; dup {
			continue
		}
		seenSvc[svc.Name] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descCudyServiceRunning, prometheus.GaugeValue, boolFloat(svc.Running), svc.Name)
		ch <- prometheus.MustNewConstMetric(collector.descCudyServiceInstances, prometheus.GaugeValue, float64(svc.Instances), svc.Name)
	}

	seenPing := make(map[string]struct{}, len(snap.Pings))
	for _, ping := range snap.Pings {
		if _, dup := seenPing[ping.Target]; dup {
			continue
		}
		seenPing[ping.Target] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descCudyPingTx, prometheus.GaugeValue, ping.Transmitted, ping.Target)
		ch <- prometheus.MustNewConstMetric(collector.descCudyPingRx, prometheus.GaugeValue, ping.Received, ping.Target)
		ch <- prometheus.MustNewConstMetric(collector.descCudyPingLoss, prometheus.GaugeValue, ping.LossRatio, ping.Target)
		if ping.HasRTT {
			ch <- prometheus.MustNewConstMetric(collector.descCudyPingRTTMin, prometheus.GaugeValue, ping.MinRTTSeconds, ping.Target)
			ch <- prometheus.MustNewConstMetric(collector.descCudyPingRTTAvg, prometheus.GaugeValue, ping.AvgRTTSeconds, ping.Target)
			ch <- prometheus.MustNewConstMetric(collector.descCudyPingRTTMax, prometheus.GaugeValue, ping.MaxRTTSeconds, ping.Target)
		}
	}
}

func (collector *Collector) collectF50(ch chan<- prometheus.Metric, snap f50.Snapshot) {
	dev := snap.Device
	cell := snap.Cellular
	ch <- prometheus.MustNewConstMetric(collector.descF50Info, prometheus.GaugeValue, 1, dev.ModelName, dev.HardwareVersion, dev.NetworkProvider, dev.FirmwareVersion, dev.CRVersion, dev.WebVersion, dev.ModemMainState, dev.WanMode, cell.NetworkType)
	ch <- prometheus.MustNewConstMetric(collector.descF50Authenticated, prometheus.GaugeValue, boolFloat(snap.Authenticated))

	emitOptionalGauge(ch, collector.descF50PinStatus, snap.Auth.PinStatus)
	emitOptionalGauge(ch, collector.descF50PinAttempts, snap.Auth.PinRemaining)
	emitOptionalGauge(ch, collector.descF50PukAttempts, snap.Auth.PukRemaining)
	emitOptionalGauge(ch, collector.descF50PwdAttempts, snap.Auth.PasswordAttemptsRemaining)
	emitOptionalGauge(ch, collector.descF50LoginLockSec, snap.Auth.LoginLockSeconds)

	if cell.HasConnected {
		ch <- prometheus.MustNewConstMetric(collector.descF50Connected, prometheus.GaugeValue, boolFloat(cell.Connected))
	}
	if cell.HasRoaming {
		ch <- prometheus.MustNewConstMetric(collector.descF50Roaming, prometheus.GaugeValue, boolFloat(cell.Roaming))
	}
	if cell.HasCAStatus {
		ch <- prometheus.MustNewConstMetric(collector.descF50CAActive, prometheus.GaugeValue, boolFloat(cell.CAActive))
	}
	emitOptionalGauge(ch, collector.descF50SignalBars, cell.SignalBars)
	emitOptionalGauge(ch, collector.descF50PPPDialFailures, cell.PPPDialFailures)

	if snap.Authenticated || cell.NetworkType != "" || snap.Radio4G.Band != "" || snap.Radio5G.Band != "" || cell.WanIPv4 != "" {
		ch <- prometheus.MustNewConstMetric(
			collector.descF50CellInfo,
			prometheus.GaugeValue,
			1,
			cell.NetworkType,
			snap.Radio4G.Band,
			snap.Radio4G.PCI,
			snap.Radio4G.CellID,
			snap.Radio5G.Band,
			snap.Radio5G.PCI,
			snap.Radio5G.CellID,
			snap.Radio5G.Channel,
			cell.CAStatus,
			cell.APN,
			cell.WanIPv4,
			cell.WanIPv6,
		)
	}

	emitOptionalGauge(ch, collector.descF50LTERSRP, snap.Radio4G.RSRP)
	emitOptionalGauge(ch, collector.descF50LTERSRQ, snap.Radio4G.RSRQ)
	emitOptionalGauge(ch, collector.descF50LTESNR, snap.Radio4G.SNR)
	emitOptionalGauge(ch, collector.descF50RSSI, snap.Radio4G.RSSI)
	emitOptionalGauge(ch, collector.descF50RSCP, snap.Radio4G.RSCP)
	emitOptionalGauge(ch, collector.descF50ECIO, snap.Radio4G.ECIO)
	emitOptionalGauge(ch, collector.descF50NR5GRSRP, snap.Radio5G.RSRP)
	emitOptionalGauge(ch, collector.descF50NR5GRSRQ, snap.Radio5G.RSRQ)
	emitOptionalGauge(ch, collector.descF50NR5GSINR, snap.Radio5G.SINR)
	emitOptionalGauge(ch, collector.descF50NR5GRSSI, snap.Radio5G.RSSI)

	if snap.Authenticated || len(snap.NeighborCells) > 0 {
		ch <- prometheus.MustNewConstMetric(collector.descF50NeighborCount, prometheus.GaugeValue, float64(len(snap.NeighborCells)))
		seenNeighbor := make(map[string]struct{}, len(snap.NeighborCells))
		for _, neighbor := range snap.NeighborCells {
			key := neighbor.Band + "|" + neighbor.EARFCN + "|" + neighbor.PCI
			if _, dup := seenNeighbor[key]; dup {
				continue
			}
			seenNeighbor[key] = struct{}{}
			emitOptionalGauge(ch, collector.descF50NeighborRSRP, neighbor.RSRP, neighbor.Band, neighbor.EARFCN, neighbor.PCI)
			emitOptionalGauge(ch, collector.descF50NeighborRSRQ, neighbor.RSRQ, neighbor.Band, neighbor.EARFCN, neighbor.PCI)
			emitOptionalGauge(ch, collector.descF50NeighborSINR, neighbor.SINR, neighbor.Band, neighbor.EARFCN, neighbor.PCI)
		}
	}

	emitOptionalGauge(ch, collector.descF50RealtimeRxBytes, snap.Traffic.RealtimeRxBytes)
	emitOptionalGauge(ch, collector.descF50RealtimeTxBytes, snap.Traffic.RealtimeTxBytes)
	emitOptionalGauge(ch, collector.descF50RealtimeDuration, snap.Traffic.RealtimeSeconds)
	emitOptionalGauge(ch, collector.descF50RealtimeRxRate, snap.Traffic.RealtimeRxBytesPerSec)
	emitOptionalGauge(ch, collector.descF50RealtimeTxRate, snap.Traffic.RealtimeTxBytesPerSec)
	emitOptionalGauge(ch, collector.descF50MonthlyRxBytes, snap.Traffic.MonthlyRxBytes)
	emitOptionalGauge(ch, collector.descF50MonthlyTxBytes, snap.Traffic.MonthlyTxBytes)
	emitOptionalGauge(ch, collector.descF50MonthlyDuration, snap.Traffic.MonthlySeconds)
	emitOptionalGauge(ch, collector.descF50TotalRxBytes, snap.Traffic.TotalRxBytes)
	emitOptionalGauge(ch, collector.descF50TotalTxBytes, snap.Traffic.TotalTxBytes)
	emitOptionalGauge(ch, collector.descF50TotalDuration, snap.Traffic.TotalSeconds)

	if snap.Wifi.HasEnabled {
		ch <- prometheus.MustNewConstMetric(collector.descF50WifiEnabled, prometheus.GaugeValue, boolFloat(snap.Wifi.Enabled))
	}
	emitOptionalGauge(ch, collector.descF50WifiClients, snap.Wifi.ClientsTotal, "all")
	emitOptionalGauge(ch, collector.descF50WifiClients, snap.Wifi.ClientsChip1, "chip1")
	emitOptionalGauge(ch, collector.descF50WifiClients, snap.Wifi.ClientsChip2, "chip2")
	emitOptionalGauge(ch, collector.descF50LANClients, snap.LANClients)
	seenClient := make(map[string]struct{}, len(snap.Clients))
	for _, client := range snap.Clients {
		key := client.AccessType + "|" + client.MAC + "|" + client.IP + "|" + client.Hostname
		if _, dup := seenClient[key]; dup {
			continue
		}
		seenClient[key] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descF50ClientInfo, prometheus.GaugeValue, 1, client.AccessType, client.MAC, client.IP, client.Hostname)
	}
	emitOptionalGauge(ch, collector.descF50PerformanceMode, dev.PerformanceMode)
	emitOptionalGauge(ch, collector.descF50USBPortSwitch, dev.USBPortSwitch)
	emitOptionalGauge(ch, collector.descF50USBNetProtocol, dev.USBNetworkProtocol)

	seenThermal := make(map[string]struct{}, len(snap.Thermals))
	for _, reading := range snap.Thermals {
		if _, dup := seenThermal[reading.Sensor]; dup {
			continue
		}
		seenThermal[reading.Sensor] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descF50ThermalTemp, prometheus.GaugeValue, reading.TempCelsius, reading.Sensor)
	}

	seenLevel := make(map[string]struct{}, len(snap.ThermalLevels))
	for _, level := range snap.ThermalLevels {
		if _, dup := seenLevel[level.Sensor]; dup {
			continue
		}
		seenLevel[level.Sensor] = struct{}{}
		ch <- prometheus.MustNewConstMetric(collector.descF50ThermalLevel, prometheus.GaugeValue, level.Level, level.Sensor)
	}
}

func (collector *Collector) ensureScrapeState(target string) *scrapeState {
	state, exists := collector.scrapes[target]
	if !exists {
		state = &scrapeState{}
		collector.scrapes[target] = state
	}
	return state
}

func emitOptionalGauge(ch chan<- prometheus.Metric, desc *prometheus.Desc, metric f50.OptionalFloat, labels ...string) {
	if !metric.Valid {
		return
	}
	ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, metric.Value, labels...)
}

func boolFloat(flag bool) float64 {
	if flag {
		return 1
	}
	return 0
}
