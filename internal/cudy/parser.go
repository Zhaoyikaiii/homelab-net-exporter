package cudy

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	loadScaleFactor = 65536.0
	linuxUserHZ     = 100.0

	USBLogLimit            = 200
	USBRebootWindowSeconds = 60
	USBDisconnect          = "disconnect"
	USBFullSpeedBoot       = "fullspeed_boot"
	USBHighSpeedEnum       = "highspeed_enum"
	USBSuperSpeedEnum      = "superspeed_enum"
	USBCDCRegister         = "cdc_ether_register"
	USBCDCUnregister       = "cdc_ether_unregister"
	USBOverCurrent         = "over_current"
	USBUnderVoltage        = "under_voltage"

	// These expressions are shared with BusyBox grep -E in the probe.
	kernelLogPrefix  = `kern\.[[:alpha:]]+[[:space:]]+kernel:[[:space:]]+\[[[:space:]]*([0-9]+[.]?[0-9]*)\][[:space:]]+`
	usbBusIDPattern  = `[0-9]+-[0-9.]+`
	usbDeviceMessage = `usb (` + usbBusIDPattern + `): (USB disconnect|new full-speed USB device|new high-speed USB device|new SuperSpeed USB device)`
	cdcEtherMessage  = `cdc_ether (` + usbBusIDPattern + `):[0-9]+\.[0-9]+ [^[:space:]]+: (register|unregister) 'cdc_ether'`
	usbPowerFault    = `over-current|under-voltage`
)

var (
	pingPacketRegex   = regexp.MustCompile(`(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received`)
	pingRTTRegex      = regexp.MustCompile(`(?:round-trip|rtt)[^=]*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms`)
	kernelLogRegex    = regexp.MustCompile(`(?:^|\s)` + kernelLogPrefix + `(.+)$`)
	usbDeviceLogRegex = regexp.MustCompile(`^` + usbDeviceMessage + `\b`)
	cdcEtherLogRegex  = regexp.MustCompile(`^` + cdcEtherMessage)
	usbPowerLogRegex  = regexp.MustCompile(`(?i)` + usbPowerFault)
	usbPowerBusRegex  = regexp.MustCompile(`^(?:hub|usb) ((?:usb[0-9]+|` + usbBusIDPattern + `)(?:-port[0-9]+)?):`)
)

// Snapshot represents one full telemetry sample from the Cudy OpenWrt router.
type Snapshot struct {
	Proxy        *ProxyHealth
	CollectedAt  time.Time
	Board        BoardInfo
	System       SystemInfo
	CPUStats     []CPUStat
	Thermals     []ThermalZone
	Conntrack    ConntrackInfo
	USBDevices   []USBDevice
	USBLogEvents []USBLogEvent
	Interfaces   []LogicalInterface
	Devices      []NetDevice
	Radios       []WifiRadio
	Stations     []WifiStation
	DHCPLeases   []DHCPLease
	Services     []ServiceStatus
	Pings        []PingResult
}

// BoardInfo holds router hardware and firmware metadata.
type BoardInfo struct {
	Model     string
	BoardName string
	Hostname  string
	Kernel    string
	Version   string
	Revision  string
	Target    string
}

// SystemInfo holds router uptime, load averages, memory, and filesystems.
type SystemInfo struct {
	UptimeSeconds  float64
	HasUptime      bool
	Load1          float64
	Load5          float64
	Load15         float64
	MemTotalBytes  float64
	MemFreeBytes   float64
	MemAvailBytes  float64
	MemBufBytes    float64
	MemCachedBytes float64
	MemSharedBytes float64
	RootTotalBytes float64
	RootUsedBytes  float64
	RootFreeBytes  float64
	RootAvailBytes float64
	TmpTotalBytes  float64
	TmpUsedBytes   float64
	TmpFreeBytes   float64
	TmpAvailBytes  float64
}

// CPUStat holds cumulative CPU time in seconds per CPU core or aggregate.
type CPUStat struct {
	CPU        string
	UserSec    float64
	NiceSec    float64
	SystemSec  float64
	IdleSec    float64
	IowaitSec  float64
	IRQSec     float64
	SoftIRQSec float64
}

// ThermalZone holds one thermal sensor reading in degrees Celsius.
type ThermalZone struct {
	Zone        string
	Type        string
	TempCelsius float64
}

// ConntrackInfo holds netfilter connection tracking counts.
type ConntrackInfo struct {
	Count    float64
	Max      float64
	HasCount bool
	HasMax   bool
}

// USBDevice describes an attached USB device and negotiated link speed.
type USBDevice struct {
	BusID     string
	VendorID  string
	ProductID string
	SpeedMbps float64
	Product   string
	DevNum    float64
	HasDevNum bool
}

// USBLogEvent identifies one kernel message within a Cudy boot.
type USBLogEvent struct {
	KernelUptimeSec float64
	EventType       string
	BusID           string
}

// LogicalInterface represents an OpenWrt netifd logical interface.
type LogicalInterface struct {
	Name          string
	Device        string
	Proto         string
	IPv4          string
	Gateway       string
	Up            bool
	Available     bool
	UptimeSeconds float64
	Metric        float64
}

// NetDevice holds kernel network interface status and cumulative packet counters.
type NetDevice struct {
	Name       string
	Type       string
	MAC        string
	Up         bool
	Carrier    bool
	MTU        float64
	SpeedMbps  float64
	Duplex     string
	HasSpeed   bool
	RxBytes    float64
	TxBytes    float64
	RxPackets  float64
	TxPackets  float64
	RxErrors   float64
	TxErrors   float64
	RxDropped  float64
	TxDropped  float64
	Collisions float64
	Multicast  float64
}

// WifiRadio holds per-AP radio configuration, signal, and client count.
type WifiRadio struct {
	Iface       string
	SSID        string
	BSSID       string
	Band        string
	Channel     string
	HWMode      string
	HTMode      string
	FreqHz      float64
	TxPowerDBm  float64
	NoiseDBm    float64
	SignalDBm   float64
	BitRateBps  float64
	HasNoise    bool
	HasSignal   bool
	ClientCount int
}

// WifiStation holds per-client Wi-Fi radio and traffic metrics.
type WifiStation struct {
	Iface        string
	SSID         string
	MAC          string
	IP           string
	Hostname     string
	SignalDBm    float64
	RxBytes      float64
	TxBytes      float64
	RxPackets    float64
	TxPackets    float64
	RxRateBps    float64
	TxRateBps    float64
	AirtimeRxSec float64
	AirtimeTxSec float64
	Authorized   bool
	Associated   bool
}

// DHCPLease represents an active dnsmasq DHCP lease.
type DHCPLease struct {
	ExpiresAt int64
	MAC       string
	IP        string
	Hostname  string
}

// ServiceStatus reports procd service running state.
type ServiceStatus struct {
	Name      string
	Running   bool
	Instances int
}

// PingResult summarizes an ICMP probe executed from the router.
type PingResult struct {
	Target        string
	Transmitted   float64
	Received      float64
	LossRatio     float64
	MinRTTSeconds float64
	AvgRTTSeconds float64
	MaxRTTSeconds float64
	HasRTT        bool
}

// ParseProbeOutput parses the sectioned shell probe output returned by the Cudy router.
func ParseProbeOutput(raw string, collectedAt time.Time) (Snapshot, error) {
	sections := splitSections(raw)
	snapshot := Snapshot{CollectedAt: collectedAt}
	var proxy ProxyHealth
	if json.Unmarshal([]byte(sections["PROXY"]), &proxy) == nil && proxy.Active != "" {
		snapshot.Proxy = &proxy
	}

	if boardText := sections["BOARD"]; boardText != "" {
		snapshot.Board = parseBoard(boardText)
	}
	if sysText := sections["SYSINFO"]; sysText != "" {
		snapshot.System = parseSystemInfo(sysText)
	}
	if procText := sections["PROCSTAT"]; procText != "" {
		snapshot.CPUStats = parseProcStat(procText)
	}
	if thermalText := sections["THERMAL"]; thermalText != "" {
		snapshot.Thermals = parseThermals(thermalText)
	}
	if ctText := sections["CONNTRACK"]; ctText != "" {
		snapshot.Conntrack = parseConntrack(ctText)
	}
	if usbText := sections["USB"]; usbText != "" {
		snapshot.USBDevices = parseUSBDevices(usbText)
	}
	if logText := sections["USBLOG"]; logText != "" {
		snapshot.USBLogEvents = parseUSBLogEvents(logText)
	}
	if ifacesText := sections["IFACES"]; ifacesText != "" {
		snapshot.Interfaces = parseInterfaces(ifacesText)
	}
	if devText := sections["DEVICES"]; devText != "" {
		snapshot.Devices = parseDevices(devText)
	}
	if dhcpText := sections["DHCP"]; dhcpText != "" {
		snapshot.DHCPLeases = parseDHCPLeases(dhcpText)
	}
	arpMap := parseARPTable(sections["ARP"])
	if wifiText := sections["WIFI_INFO"]; wifiText != "" {
		snapshot.Radios, snapshot.Stations = parseWifiInfo(wifiText, snapshot.DHCPLeases, arpMap)
	}
	if svcText := sections["SERVICES"]; svcText != "" {
		snapshot.Services = parseServices(svcText)
	}
	if pingText := sections["PING"]; pingText != "" {
		snapshot.Pings = parsePings(pingText)
	}
	return snapshot, nil
}

func splitSections(raw string) map[string]string {
	sections := make(map[string]string)
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	currentName := ""
	var currentLines []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") && len(trimmed) > 6 {
			if currentName != "" {
				sections[currentName] = strings.TrimSpace(strings.Join(currentLines, "\n"))
			}
			currentName = strings.TrimSuffix(strings.TrimPrefix(trimmed, "==="), "===")
			currentLines = nil
			continue
		}
		if currentName != "" {
			currentLines = append(currentLines, line)
		}
	}
	if currentName != "" {
		sections[currentName] = strings.TrimSpace(strings.Join(currentLines, "\n"))
	}
	return sections
}

func parseBoard(raw string) BoardInfo {
	var payload struct {
		Kernel    string `json:"kernel"`
		Hostname  string `json:"hostname"`
		Model     string `json:"model"`
		BoardName string `json:"board_name"`
		Release   struct {
			Version  string `json:"version"`
			Revision string `json:"revision"`
			Target   string `json:"target"`
		} `json:"release"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return BoardInfo{}
	}
	return BoardInfo{
		Model:     payload.Model,
		BoardName: payload.BoardName,
		Hostname:  payload.Hostname,
		Kernel:    payload.Kernel,
		Version:   payload.Release.Version,
		Revision:  payload.Release.Revision,
		Target:    payload.Release.Target,
	}
}

func parseSystemInfo(raw string) SystemInfo {
	var payload struct {
		Uptime *float64  `json:"uptime"`
		Load   []float64 `json:"load"`
		Memory struct {
			Total     float64 `json:"total"`
			Free      float64 `json:"free"`
			Shared    float64 `json:"shared"`
			Buffered  float64 `json:"buffered"`
			Available float64 `json:"available"`
			Cached    float64 `json:"cached"`
		} `json:"memory"`
		Root struct {
			Total float64 `json:"total"`
			Free  float64 `json:"free"`
			Used  float64 `json:"used"`
			Avail float64 `json:"avail"`
		} `json:"root"`
		Tmp struct {
			Total float64 `json:"total"`
			Free  float64 `json:"free"`
			Used  float64 `json:"used"`
			Avail float64 `json:"avail"`
		} `json:"tmp"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return SystemInfo{}
	}
	info := SystemInfo{
		MemTotalBytes:  payload.Memory.Total,
		MemFreeBytes:   payload.Memory.Free,
		MemAvailBytes:  payload.Memory.Available,
		MemBufBytes:    payload.Memory.Buffered,
		MemCachedBytes: payload.Memory.Cached,
		MemSharedBytes: payload.Memory.Shared,
		RootTotalBytes: payload.Root.Total * 1024,
		RootFreeBytes:  payload.Root.Free * 1024,
		RootUsedBytes:  payload.Root.Used * 1024,
		RootAvailBytes: payload.Root.Avail * 1024,
		TmpTotalBytes:  payload.Tmp.Total * 1024,
		TmpFreeBytes:   payload.Tmp.Free * 1024,
		TmpUsedBytes:   payload.Tmp.Used * 1024,
		TmpAvailBytes:  payload.Tmp.Avail * 1024,
	}
	if payload.Uptime != nil && *payload.Uptime >= 0 {
		info.UptimeSeconds = *payload.Uptime
		info.HasUptime = true
	}
	if len(payload.Load) >= 3 {
		info.Load1 = payload.Load[0] / loadScaleFactor
		info.Load5 = payload.Load[1] / loadScaleFactor
		info.Load15 = payload.Load[2] / loadScaleFactor
	}
	return info
}

func parseProcStat(raw string) []CPUStat {
	var stats []CPUStat
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		cpuName := fields[0]
		if cpuName == "cpu" {
			cpuName = "all"
		}
		stats = append(stats, CPUStat{
			CPU:        cpuName,
			UserSec:    parseFloatField(fields[1]) / linuxUserHZ,
			NiceSec:    parseFloatField(fields[2]) / linuxUserHZ,
			SystemSec:  parseFloatField(fields[3]) / linuxUserHZ,
			IdleSec:    parseFloatField(fields[4]) / linuxUserHZ,
			IowaitSec:  parseFloatField(fields[5]) / linuxUserHZ,
			IRQSec:     parseFloatField(fields[6]) / linuxUserHZ,
			SoftIRQSec: parseFloatField(fields[7]) / linuxUserHZ,
		})
	}
	return stats
}

func parseThermals(raw string) []ThermalZone {
	var zones []ThermalZone
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			continue
		}
		milliCelsius, err := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
		if err != nil {
			continue
		}
		zones = append(zones, ThermalZone{
			Zone:        strings.TrimSpace(parts[0]),
			Type:        strings.TrimSpace(parts[1]),
			TempCelsius: milliCelsius / 1000.0,
		})
	}
	return zones
}

func parseConntrack(raw string) ConntrackInfo {
	fields := strings.Fields(raw)
	var info ConntrackInfo
	if len(fields) >= 1 {
		if val, err := strconv.ParseFloat(fields[0], 64); err == nil {
			info.Count = val
			info.HasCount = true
		}
	}
	if len(fields) >= 2 {
		if val, err := strconv.ParseFloat(fields[1], 64); err == nil {
			info.Max = val
			info.HasMax = true
		}
	}
	return info
}

func parseUSBDevices(raw string) []USBDevice {
	var devices []USBDevice
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) < 4 {
			continue
		}
		speed, _ := strconv.ParseFloat(strings.TrimSpace(parts[3]), 64)
		product := ""
		if len(parts) >= 5 {
			product = strings.TrimSpace(parts[4])
		}
		device := USBDevice{
			BusID:     strings.TrimSpace(parts[0]),
			VendorID:  strings.TrimSpace(parts[1]),
			ProductID: strings.TrimSpace(parts[2]),
			SpeedMbps: speed,
			Product:   product,
		}
		if len(parts) >= 6 {
			if n, err := strconv.ParseUint(strings.TrimSpace(parts[5]), 10, 32); err == nil && n > 0 {
				device.DevNum, device.HasDevNum = float64(n), true
			}
		}
		devices = append(devices, device)
	}
	return devices
}

func parseUSBLogEvents(raw string) []USBLogEvent {
	var events []USBLogEvent
	for _, line := range strings.Split(raw, "\n") {
		m := kernelLogRegex.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		uptime, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			continue
		}
		eventType, busID := parseUSBLogMessage(m[2])
		if eventType != "" {
			events = append(events, USBLogEvent{uptime, eventType, strings.Clone(busID)})
		}
	}
	return events
}

func parseUSBLogMessage(message string) (eventType, busID string) {
	if m := usbDeviceLogRegex.FindStringSubmatch(message); m != nil {
		switch m[2] {
		case "USB disconnect":
			return USBDisconnect, m[1]
		case "new full-speed USB device":
			return USBFullSpeedBoot, m[1]
		case "new high-speed USB device":
			return USBHighSpeedEnum, m[1]
		case "new SuperSpeed USB device":
			return USBSuperSpeedEnum, m[1]
		}
	}
	if m := cdcEtherLogRegex.FindStringSubmatch(message); m != nil {
		if m[2] == "register" {
			return USBCDCRegister, m[1]
		}
		return USBCDCUnregister, m[1]
	}
	if fault := usbPowerLogRegex.FindString(message); fault != "" {
		if m := usbPowerBusRegex.FindStringSubmatch(message); m != nil {
			busID = m[1]
		}
		if strings.EqualFold(fault, "over-current") {
			return USBOverCurrent, busID
		}
		return USBUnderVoltage, busID
	}
	return "", ""
}

// MatchUSBReboot returns the full-speed boot event for a completed CDC registration.
// Supports both USB 3.0 (SuperSpeed on companion bus with same port path) and
// USB 2.0 (high-speed on the same bus as full-speed boot), including cable swaps
// between USB 3.0 and USB 2.0 on the same physical port.
func MatchUSBReboot(history []USBLogEvent, event USBLogEvent) (USBLogEvent, bool) {
	if event.EventType != USBCDCRegister {
		return USBLogEvent{}, false
	}
	var boot USBLogEvent
	_, port, _ := strings.Cut(event.BusID, "-")
	stage := 0 // 0: enum (SuperSpeed or high-speed), 1: fullspeed_boot, 2: disconnect
	var enumType string
	before := event.KernelUptimeSec
	for _, prev := range slices.Backward(history) {
		if prev.KernelUptimeSec < event.KernelUptimeSec-USBRebootWindowSeconds {
			break
		}
		sameBus := prev.BusID == event.BusID
		_, prevPort, _ := strings.Cut(prev.BusID, "-")
		if sameBus && prev.EventType == USBCDCRegister {
			break // An earlier registration already closed this sequence.
		}
		if prev.KernelUptimeSec > before {
			continue
		}
		switch stage {
		case 0:
			if !sameBus || (prev.EventType != USBSuperSpeedEnum && prev.EventType != USBHighSpeedEnum) {
				continue
			}
			enumType = prev.EventType
			stage = 1
		case 1:
			if prev.EventType != USBFullSpeedBoot || prevPort != port {
				continue
			}
			// SuperSpeed uses a companion bus; high-speed shares the USB2 root hub bus.
			if enumType == USBSuperSpeedEnum && sameBus {
				continue
			}
			if enumType == USBHighSpeedEnum && !sameBus {
				continue
			}
			boot = prev
			stage = 2
		case 2:
			if prev.EventType == USBDisconnect && prevPort == port {
				return boot, true
			}
			continue
		}
		before = prev.KernelUptimeSec
	}
	return USBLogEvent{}, false
}

func parseInterfaces(raw string) []LogicalInterface {
	var payload struct {
		Interface []struct {
			Name        string  `json:"interface"`
			Up          bool    `json:"up"`
			Available   bool    `json:"available"`
			Uptime      float64 `json:"uptime"`
			L3Device    string  `json:"l3_device"`
			Device      string  `json:"device"`
			Proto       string  `json:"proto"`
			Metric      float64 `json:"metric"`
			IPv4Address []struct {
				Address string `json:"address"`
			} `json:"ipv4-address"`
			Route []struct {
				Target  string `json:"target"`
				Nexthop string `json:"nexthop"`
			} `json:"route"`
		} `json:"interface"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil
	}
	result := make([]LogicalInterface, 0, len(payload.Interface))
	for _, item := range payload.Interface {
		dev := item.L3Device
		if dev == "" {
			dev = item.Device
		}
		ipv4 := ""
		if len(item.IPv4Address) > 0 {
			ipv4 = item.IPv4Address[0].Address
		}
		gateway := ""
		for _, rt := range item.Route {
			if rt.Target == "0.0.0.0" && rt.Nexthop != "" {
				gateway = rt.Nexthop
				break
			}
		}
		result = append(result, LogicalInterface{
			Name:          item.Name,
			Device:        dev,
			Proto:         item.Proto,
			IPv4:          ipv4,
			Gateway:       gateway,
			Up:            item.Up,
			Available:     item.Available,
			UptimeSeconds: item.Uptime,
			Metric:        item.Metric,
		})
	}
	return result
}

func parseDevices(raw string) []NetDevice {
	var payload map[string]struct {
		Type       string  `json:"type"`
		Up         bool    `json:"up"`
		Carrier    bool    `json:"carrier"`
		MTU        float64 `json:"mtu"`
		Speed      string  `json:"speed"`
		MACAddr    string  `json:"macaddr"`
		Statistics struct {
			RxBytes    float64 `json:"rx_bytes"`
			TxBytes    float64 `json:"tx_bytes"`
			RxPackets  float64 `json:"rx_packets"`
			TxPackets  float64 `json:"tx_packets"`
			RxErrors   float64 `json:"rx_errors"`
			TxErrors   float64 `json:"tx_errors"`
			RxDropped  float64 `json:"rx_dropped"`
			TxDropped  float64 `json:"tx_dropped"`
			Collisions float64 `json:"collisions"`
			Multicast  float64 `json:"multicast"`
		} `json:"statistics"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil
	}
	devices := make([]NetDevice, 0, len(payload))
	for name, entry := range payload {
		speedMbps, duplex, hasSpeed := parseLinkSpeed(entry.Speed)
		devices = append(devices, NetDevice{
			Name:       name,
			Type:       entry.Type,
			MAC:        strings.ToLower(entry.MACAddr),
			Up:         entry.Up,
			Carrier:    entry.Carrier,
			MTU:        entry.MTU,
			SpeedMbps:  speedMbps,
			Duplex:     duplex,
			HasSpeed:   hasSpeed,
			RxBytes:    entry.Statistics.RxBytes,
			TxBytes:    entry.Statistics.TxBytes,
			RxPackets:  entry.Statistics.RxPackets,
			TxPackets:  entry.Statistics.TxPackets,
			RxErrors:   entry.Statistics.RxErrors,
			TxErrors:   entry.Statistics.TxErrors,
			RxDropped:  entry.Statistics.RxDropped,
			TxDropped:  entry.Statistics.TxDropped,
			Collisions: entry.Statistics.Collisions,
			Multicast:  entry.Statistics.Multicast,
		})
	}
	return devices
}

func parseLinkSpeed(raw string) (float64, string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, "", false
	}
	last := trimmed[len(trimmed)-1]
	duplex := "unknown"
	numPart := trimmed
	switch last {
	case 'F', 'f':
		duplex = "full"
		numPart = trimmed[:len(trimmed)-1]
	case 'H', 'h':
		duplex = "half"
		numPart = trimmed[:len(trimmed)-1]
	}
	speed, err := strconv.ParseFloat(numPart, 64)
	if err != nil {
		return 0, "", false
	}
	return speed, duplex, true
}

func parseDHCPLeases(raw string) []DHCPLease {
	var leases []DHCPLease
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		expires, _ := strconv.ParseInt(fields[0], 10, 64)
		hostname := fields[3]
		if hostname == "*" {
			hostname = ""
		}
		leases = append(leases, DHCPLease{
			ExpiresAt: expires,
			MAC:       strings.ToLower(fields[1]),
			IP:        fields[2],
			Hostname:  hostname,
		})
	}
	return leases
}

func parseARPTable(raw string) map[string]string {
	arpMap := make(map[string]string)
	for idx, line := range strings.Split(raw, "\n") {
		if idx == 0 && strings.Contains(line, "IP address") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		mac := strings.ToLower(fields[3])
		if mac == "00:00:00:00:00:00" {
			continue
		}
		if _, exists := arpMap[mac]; !exists {
			arpMap[mac] = fields[0]
		}
	}
	return arpMap
}

func parseWifiInfo(raw string, leases []DHCPLease, arpMap map[string]string) ([]WifiRadio, []WifiStation) {
	leaseByMAC := make(map[string]DHCPLease, len(leases))
	for _, lease := range leases {
		leaseByMAC[lease.MAC] = lease
	}

	lines := strings.Split(raw, "\n")
	var radios []WifiRadio
	var stations []WifiStation
	var currentIface string
	var mode string
	var blockLines []string
	ssidByIface := make(map[string]string)

	flushBlock := func() {
		if currentIface == "" || len(blockLines) == 0 {
			blockLines = nil
			return
		}
		content := strings.TrimSpace(strings.Join(blockLines, "\n"))
		blockLines = nil
		if content == "" {
			return
		}
		switch mode {
		case "IFACE":
			radio := parseIwinfoBlock(currentIface, content)
			ssidByIface[currentIface] = radio.SSID
			radios = append(radios, radio)
		case "CLIENTS":
			parsedStations := parseHostapdClients(currentIface, ssidByIface[currentIface], content, leaseByMAC, arpMap)
			stations = append(stations, parsedStations...)
		}
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "IFACE:") {
			flushBlock()
			mode = "IFACE"
			currentIface = strings.TrimPrefix(trimmed, "IFACE:")
			continue
		}
		if strings.HasPrefix(trimmed, "CLIENTS:") {
			flushBlock()
			mode = "CLIENTS"
			currentIface = strings.TrimPrefix(trimmed, "CLIENTS:")
			continue
		}
		blockLines = append(blockLines, line)
	}
	flushBlock()

	countsByIface := make(map[string]int)
	for _, station := range stations {
		countsByIface[station.Iface]++
	}
	for idx := range radios {
		radios[idx].ClientCount = countsByIface[radios[idx].Iface]
	}
	return radios, stations
}

func parseIwinfoBlock(iface string, content string) WifiRadio {
	radio := WifiRadio{Iface: iface}
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "ESSID:") {
			if start := strings.Index(trimmed, `"`); start >= 0 {
				if end := strings.LastIndex(trimmed, `"`); end > start {
					radio.SSID = trimmed[start+1 : end]
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "Access Point:") {
			radio.BSSID = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "Access Point:")))
			continue
		}
		if channelIdx := strings.Index(trimmed, "Channel:"); channelIdx >= 0 {
			parseChannelLine(trimmed[channelIdx:], &radio)
			continue
		}
		if strings.HasPrefix(trimmed, "Tx-Power:") {
			if fields := strings.Fields(strings.TrimPrefix(trimmed, "Tx-Power:")); len(fields) >= 1 {
				radio.TxPowerDBm, _ = strconv.ParseFloat(fields[0], 64)
			}
			continue
		}
		if strings.HasPrefix(trimmed, "Signal:") {
			parseSignalNoiseLine(trimmed, &radio)
			continue
		}
		if strings.HasPrefix(trimmed, "Bit Rate:") {
			if fields := strings.Fields(strings.TrimPrefix(trimmed, "Bit Rate:")); len(fields) >= 1 {
				if mbps, err := strconv.ParseFloat(fields[0], 64); err == nil {
					radio.BitRateBps = mbps * 1e6
				}
			}
			continue
		}
		if hwIdx := strings.Index(trimmed, "HW Mode(s):"); hwIdx >= 0 {
			radio.HWMode = strings.TrimSpace(trimmed[hwIdx+len("HW Mode(s):"):])
		}
	}
	return radio
}

func parseChannelLine(line string, radio *WifiRadio) {
	afterChannel := strings.TrimSpace(strings.TrimPrefix(line, "Channel:"))
	fields := strings.Fields(afterChannel)
	if len(fields) >= 1 {
		radio.Channel = fields[0]
	}
	if openIdx := strings.Index(line, "("); openIdx >= 0 {
		if closeIdx := strings.Index(line[openIdx:], ")"); closeIdx > 1 {
			freqParts := strings.Fields(line[openIdx+1 : openIdx+closeIdx])
			if len(freqParts) >= 1 {
				if ghz, err := strconv.ParseFloat(freqParts[0], 64); err == nil {
					radio.FreqHz = ghz * 1e9
					radio.Band = classifyBand(ghz)
				}
			}
		}
	}
	if htIdx := strings.Index(line, "HT Mode:"); htIdx >= 0 {
		radio.HTMode = strings.TrimSpace(line[htIdx+len("HT Mode:"):])
	}
}

func parseSignalNoiseLine(line string, radio *WifiRadio) {
	noiseIdx := strings.Index(line, "Noise:")
	sigPart := line
	if noiseIdx >= 0 {
		sigPart = line[:noiseIdx]
		noiseFields := strings.Fields(strings.TrimPrefix(line[noiseIdx:], "Noise:"))
		if len(noiseFields) >= 1 {
			if noiseVal, err := strconv.ParseFloat(noiseFields[0], 64); err == nil {
				radio.NoiseDBm = noiseVal
				radio.HasNoise = true
			}
		}
	}
	sigFields := strings.Fields(strings.TrimPrefix(sigPart, "Signal:"))
	if len(sigFields) >= 1 {
		if sigVal, err := strconv.ParseFloat(sigFields[0], 64); err == nil {
			radio.SignalDBm = sigVal
			radio.HasSignal = true
		}
	}
}

func classifyBand(ghz float64) string {
	switch {
	case ghz >= 5.9:
		return "6GHz"
	case ghz >= 4.9:
		return "5GHz"
	case ghz > 0:
		return "2.4GHz"
	default:
		return "unknown"
	}
}

func parseHostapdClients(iface string, ssid string, raw string, leaseByMAC map[string]DHCPLease, arpMap map[string]string) []WifiStation {
	var payload struct {
		Clients map[string]struct {
			Assoc      bool    `json:"assoc"`
			Authorized bool    `json:"authorized"`
			Signal     float64 `json:"signal"`
			Bytes      struct {
				Rx float64 `json:"rx"`
				Tx float64 `json:"tx"`
			} `json:"bytes"`
			Packets struct {
				Rx float64 `json:"rx"`
				Tx float64 `json:"tx"`
			} `json:"packets"`
			Airtime struct {
				Rx float64 `json:"rx"`
				Tx float64 `json:"tx"`
			} `json:"airtime"`
			Rate struct {
				Rx float64 `json:"rx"`
				Tx float64 `json:"tx"`
			} `json:"rate"`
		} `json:"clients"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil
	}
	stations := make([]WifiStation, 0, len(payload.Clients))
	for rawMAC, client := range payload.Clients {
		mac := strings.ToLower(rawMAC)
		ip := arpMap[mac]
		hostname := ""
		if lease, ok := leaseByMAC[mac]; ok {
			if ip == "" {
				ip = lease.IP
			}
			hostname = lease.Hostname
		}
		// hostapd ubus reports station rates in units of 10 bit/s.
		stations = append(stations, WifiStation{
			Iface:        iface,
			SSID:         ssid,
			MAC:          mac,
			IP:           ip,
			Hostname:     hostname,
			SignalDBm:    client.Signal,
			RxBytes:      client.Bytes.Rx,
			TxBytes:      client.Bytes.Tx,
			RxPackets:    client.Packets.Rx,
			TxPackets:    client.Packets.Tx,
			RxRateBps:    client.Rate.Rx * 10.0,
			TxRateBps:    client.Rate.Tx * 10.0,
			AirtimeRxSec: client.Airtime.Rx / 1e6,
			AirtimeTxSec: client.Airtime.Tx / 1e6,
			Authorized:   client.Authorized,
			Associated:   client.Assoc,
		})
	}
	return stations
}

func parseServices(raw string) []ServiceStatus {
	var services []ServiceStatus
	lines := strings.Split(raw, "\n")
	currentName := ""
	var jsonLines []string

	flushService := func() {
		if currentName == "" {
			return
		}
		body := strings.TrimSpace(strings.Join(jsonLines, "\n"))
		jsonLines = nil
		status := ServiceStatus{Name: currentName}
		if body != "" {
			var payload map[string]struct {
				Instances map[string]struct {
					Running bool `json:"running"`
				} `json:"instances"`
			}
			if err := json.Unmarshal([]byte(body), &payload); err == nil {
				if entry, exists := payload[currentName]; exists {
					status.Instances = len(entry.Instances)
					for _, instance := range entry.Instances {
						if instance.Running {
							status.Running = true
						}
					}
				}
			}
		}
		services = append(services, status)
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "SVC:") {
			flushService()
			currentName = strings.TrimPrefix(trimmed, "SVC:")
			continue
		}
		jsonLines = append(jsonLines, line)
	}
	flushService()
	return services
}

func parsePings(raw string) []PingResult {
	var results []PingResult
	lines := strings.Split(raw, "\n")
	currentTarget := ""
	var blockLines []string

	flushPing := func() {
		if currentTarget == "" {
			return
		}
		content := strings.Join(blockLines, "\n")
		blockLines = nil
		result := PingResult{Target: currentTarget, LossRatio: 1.0}
		if match := pingPacketRegex.FindStringSubmatch(content); len(match) == 3 {
			result.Transmitted = parseFloatField(match[1])
			result.Received = parseFloatField(match[2])
			if result.Transmitted > 0 {
				result.LossRatio = 1.0 - (result.Received / result.Transmitted)
			}
		}
		if match := pingRTTRegex.FindStringSubmatch(content); len(match) == 4 {
			result.MinRTTSeconds = parseFloatField(match[1]) / 1000.0
			result.AvgRTTSeconds = parseFloatField(match[2]) / 1000.0
			result.MaxRTTSeconds = parseFloatField(match[3]) / 1000.0
			result.HasRTT = true
		}
		results = append(results, result)
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "TARGET:") {
			flushPing()
			currentTarget = strings.TrimPrefix(trimmed, "TARGET:")
			continue
		}
		blockLines = append(blockLines, line)
	}
	flushPing()
	return results
}

func parseFloatField(raw string) float64 {
	val, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil {
		return 0
	}
	return val
}

// BuildProbeCommand constructs the single read-only shell command run over SSH on Cudy.
func BuildProbeCommand(services []string, pingTargets []string, pingCount int) string {
	if pingCount <= 0 {
		pingCount = 2
	}
	var builder strings.Builder
	builder.WriteString("echo '===PROXY==='; cat /tmp/us-home-health/state 2>/dev/null || true; echo; ")
	builder.WriteString("echo '===BOARD==='; ubus call system board 2>/dev/null || true; ")
	builder.WriteString("echo '===SYSINFO==='; ubus call system info 2>/dev/null || true; ")
	builder.WriteString("echo '===PROCSTAT==='; cat /proc/stat 2>/dev/null || true; ")
	builder.WriteString("echo '===THERMAL==='; for zone in /sys/class/thermal/thermal_zone*; do [ -e \"$zone\" ] || continue; printf '%s\t%s\t%s\n' \"${zone##*/}\" \"$(cat \"$zone/type\" 2>/dev/null)\" \"$(cat \"$zone/temp\" 2>/dev/null)\"; done; ")
	builder.WriteString("echo '===CONNTRACK==='; printf '%s\t%s\n' \"$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null)\" \"$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null)\"; ")
	builder.WriteString("echo '===USB==='; for dev in /sys/bus/usb/devices/*; do [ -f \"$dev/idVendor\" ] || continue; printf '%s\t%s\t%s\t%s\t%s\t%s\n' \"${dev##*/}\" \"$(cat \"$dev/idVendor\" 2>/dev/null)\" \"$(cat \"$dev/idProduct\" 2>/dev/null)\" \"$(cat \"$dev/speed\" 2>/dev/null)\" \"$(cat \"$dev/product\" 2>/dev/null)\" \"$(cat \"$dev/devnum\" 2>/dev/null)\"; done; ")
	const usbLogFilter = kernelLogPrefix + "(" + usbDeviceMessage + "|" + cdcEtherMessage + "|.*(" + usbPowerFault + "))"
	fmt.Fprintf(&builder, `echo '===USBLOG==='; logread 2>/dev/null | grep -Ei "%s" | tail -n %d; `, usbLogFilter, USBLogLimit)
	builder.WriteString("echo '===IFACES==='; ubus call network.interface dump 2>/dev/null || true; ")
	builder.WriteString("echo '===DEVICES==='; ubus call network.device status 2>/dev/null || true; ")
	builder.WriteString("echo '===WIFI_INFO==='; for iface in $(iwinfo 2>/dev/null | awk '/ESSID:/ {print $1}'); do echo \"IFACE:$iface\"; iwinfo \"$iface\" info 2>/dev/null || true; echo \"CLIENTS:$iface\"; ubus call \"hostapd.$iface\" get_clients 2>/dev/null || true; done; ")
	builder.WriteString("echo '===DHCP==='; cat /tmp/dhcp.leases 2>/dev/null || true; ")
	builder.WriteString("echo '===ARP==='; cat /proc/net/arp 2>/dev/null || true; ")
	if len(services) > 0 {
		builder.WriteString("echo '===SERVICES==='; ")
		for _, svc := range services {
			builder.WriteString(fmt.Sprintf("echo 'SVC:%s'; ubus call service list '{\"name\":\"%s\"}' 2>/dev/null || true; ", svc, svc))
		}
	}
	if len(pingTargets) > 0 {
		builder.WriteString("echo '===PING==='; ")
		for _, target := range pingTargets {
			builder.WriteString(fmt.Sprintf("echo 'TARGET:%s'; ping -c %d -W 1 %s 2>&1 || true; ", target, pingCount, target))
		}
	}
	return builder.String()
}
