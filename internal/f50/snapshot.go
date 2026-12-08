package f50

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
)

// OptionalFloat stores a parsed floating-point telemetry value and whether it was present and valid.
type OptionalFloat struct {
	Value float64
	Valid bool
}

// Snapshot represents one telemetry sample collected from the ZTE F50 5G CPE.
type Snapshot struct {
	CollectedAt   time.Time
	Authenticated bool
	AuthError     string
	Device        DeviceInfo
	Auth          AuthInfo
	Cellular      CellularInfo
	Radio4G       Radio4GInfo
	Radio5G       Radio5GInfo
	NeighborCells []NeighborCell
	Traffic       TrafficInfo
	Wifi          WifiInfo
	Clients       []ClientDevice
	LANClients    OptionalFloat
	Thermals      []ThermalReading
	ThermalLevels []ThermalLevel
}

// DeviceInfo holds device metadata and firmware identifiers.
type DeviceInfo struct {
	ModelName          string
	HardwareVersion    string
	NetworkProvider    string
	FirmwareVersion    string
	CRVersion          string
	WebVersion         string
	ModemMainState     string
	WanMode            string
	WanAutoMode        string
	NewVersionState    string
	UpgradeState       string
	PerformanceMode    OptionalFloat
	USBPortSwitch      OptionalFloat
	USBNetworkProtocol OptionalFloat
}

// AuthInfo holds public login, SIM PIN, and lockout status.
type AuthInfo struct {
	LogInfo                   string
	PinStatus                 OptionalFloat
	PinRemaining              OptionalFloat
	PukRemaining              OptionalFloat
	PasswordAttemptsRemaining OptionalFloat
	LoginLockSeconds          OptionalFloat
}

// CellularInfo holds WAN connection, carrier aggregation, and IP state.
type CellularInfo struct {
	NetworkType      string
	PPPStatus        string
	WanConnectStatus string
	DHCPWanStatus    string
	Connected        bool
	HasConnected     bool
	Roaming          bool
	HasRoaming       bool
	CAActive         bool
	HasCAStatus      bool
	CAStatus         string
	APN              string
	PDPType          string
	IPv6PDPType      string
	WanIPv4          string
	WanIPv6          string
	LanIPv4          string
	SignalBars       OptionalFloat
	PPPDialFailures  OptionalFloat
}

// Radio4GInfo holds LTE/3G cellular radio measurements and serving cell metadata.
type Radio4GInfo struct {
	Band      string
	Bandwidth string
	ARFCN     string
	PCI       string
	CellID    string
	SCellBand string
	RSRP      OptionalFloat
	RSRQ      OptionalFloat
	SNR       OptionalFloat
	RSSI      OptionalFloat
	RSCP      OptionalFloat
	ECIO      OptionalFloat
}

// Radio5GInfo holds 5G NR radio measurements and serving cell metadata.
type Radio5GInfo struct {
	Band      string
	Bandwidth string
	Channel   string
	PCI       string
	CellID    string
	RSRP      OptionalFloat
	RSRQ      OptionalFloat
	SINR      OptionalFloat
	RSSI      OptionalFloat
}

// NeighborCell holds one detected cellular neighbor cell measurement.
type NeighborCell struct {
	Band   string
	EARFCN string
	PCI    string
	RSRP   OptionalFloat
	RSRQ   OptionalFloat
	SINR   OptionalFloat
}

// ClientDevice holds one Wi-Fi or USB/LAN client attached directly to the F50.
type ClientDevice struct {
	AccessType string
	MAC        string
	IP         string
	Hostname   string
}

// TrafficInfo holds realtime, monthly, and cumulative cellular byte and rate counters.
type TrafficInfo struct {
	RealtimeRxBytes       OptionalFloat
	RealtimeTxBytes       OptionalFloat
	RealtimeSeconds       OptionalFloat
	RealtimeRxBytesPerSec OptionalFloat
	RealtimeTxBytesPerSec OptionalFloat
	MonthlyRxBytes        OptionalFloat
	MonthlyTxBytes        OptionalFloat
	MonthlySeconds        OptionalFloat
	TotalRxBytes          OptionalFloat
	TotalTxBytes          OptionalFloat
	TotalSeconds          OptionalFloat
}

// WifiInfo holds F50 onboard Wi-Fi status and attached station counts.
type WifiInfo struct {
	Enabled      bool
	HasEnabled   bool
	ClientsTotal OptionalFloat
	ClientsChip1 OptionalFloat
	ClientsChip2 OptionalFloat
}

// ThermalReading holds one temperature sensor reading in degrees Celsius.
type ThermalReading struct {
	Sensor      string
	TempCelsius float64
}

// ThermalLevel holds one thermal throttling or PA thermal level.
type ThermalLevel struct {
	Sensor string
	Level  float64
}

// ParseFields converts merged ZTE goform key-value strings into a structured Snapshot.
func ParseFields(fields map[string]string, collectedAt time.Time) Snapshot {
	logInfo := cleanText(fields["loginfo"])
	snapshot := Snapshot{
		CollectedAt:   collectedAt,
		Authenticated: strings.EqualFold(logInfo, "ok"),
		Device: DeviceInfo{
			ModelName:          cleanText(fields["model_name"]),
			HardwareVersion:    cleanText(fields["hardware_version"]),
			NetworkProvider:    cleanText(fields["network_provider"]),
			FirmwareVersion:    cleanText(fields["wa_inner_version"]),
			CRVersion:          cleanText(fields["cr_version"]),
			WebVersion:         cleanText(fields["web_version"]),
			ModemMainState:     cleanText(fields["modem_main_state"]),
			WanMode:            cleanText(fields["opms_wan_mode"]),
			WanAutoMode:        cleanText(fields["opms_wan_auto_mode"]),
			NewVersionState:    cleanText(fields["new_version_state"]),
			UpgradeState:       cleanText(fields["current_upgrade_state"]),
			PerformanceMode:    parseOptionalFloat(fields["performance_mode"]),
			USBPortSwitch:      parseOptionalFloat(fields["usb_port_switch"]),
			USBNetworkProtocol: parseOptionalFloat(fields["usb_network_protocal"]),
		},
		Auth: AuthInfo{
			LogInfo:                   logInfo,
			PinStatus:                 parseOptionalFloat(fields["pin_status"]),
			PinRemaining:              parseOptionalFloat(fields["pinnumber"]),
			PukRemaining:              parseOptionalFloat(fields["puknumber"]),
			PasswordAttemptsRemaining: parseOptionalFloat(fields["psw_fail_num_str"]),
			LoginLockSeconds:          parseOptionalFloat(fields["login_lock_time"]),
		},
		Cellular: CellularInfo{
			NetworkType:      cleanText(fields["network_type"]),
			PPPStatus:        cleanText(fields["ppp_status"]),
			WanConnectStatus: cleanText(fields["wan_connect_status"]),
			DHCPWanStatus:    cleanText(fields["dhcp_wan_status"]),
			CAStatus:         firstNonEmpty(fields["wan_lte_ca"], fields["Lte_ca_status"]),
			APN:              cleanText(fields["wan_apn"]),
			PDPType:          cleanText(fields["pdp_type"]),
			IPv6PDPType:      cleanText(fields["ipv6_pdp_type"]),
			WanIPv4:          cleanText(fields["wan_ipaddr"]),
			WanIPv6:          cleanText(fields["ipv6_wan_ipaddr"]),
			LanIPv4:          cleanText(fields["lan_ipaddr"]),
			SignalBars:       parseOptionalFloat(fields["signalbar"]),
			PPPDialFailures:  parseFirstOptionalFloat(fields["ppp_dial_conn_fail_counter"], fields["ppp_dial_fail_times"]),
		},
		Radio4G: Radio4GInfo{
			Band:      firstNonEmpty(fields["lte_ca_pcell_band"], fields["wan_active_band"], formatBand("B", fields["Lte_bands"]), formatBand("W", fields["wcdma_bands"])),
			Bandwidth: firstNonEmpty(fields["lte_ca_pcell_bandwidth"], fields["Lte_bands_widths"], fields["wcdma_bands_widths"]),
			ARFCN:     firstNonEmpty(fields["lte_ca_pcell_arfcn"], fields["wan_active_channel"], fields["Lte_fcn"], fields["wcdma_fcn"]),
			PCI:       firstNonEmpty(fields["lte_pci"], fields["Lte_pci"], fields["wcdma_pci"]),
			CellID:    firstNonEmpty(fields["cell_id"], fields["Lte_cell_id"], fields["wcdma_cell_id"]),
			SCellBand: cleanText(fields["lte_ca_scell_band"]),
			RSRP:      parseFirstSignalFloat(true, fields["lte_rsrp"], fields["Lte_signal_strength"]),
			RSRQ:      parseSignalFloat(fields["lte_rsrq"], true),
			SNR:       parseFirstSignalFloat(false, fields["lte_snr"], fields["Lte_snr"], fields["wcdma_snr"]),
			RSSI:      parseSignalFloat(fields["rssi"], true),
			RSCP:      parseFirstSignalFloat(true, fields["rscp"], fields["wcdma_signal_strength"]),
			ECIO:      parseSignalFloat(fields["ecio"], false),
		},
		Radio5G: Radio5GInfo{
			Band:      firstNonEmpty(fields["nr5g_action_band"], fields["ZCELLINFO_band"], formatBand("n", fields["Nr_bands"])),
			Bandwidth: cleanText(fields["Nr_band_widths"]),
			Channel:   firstNonEmpty(fields["nr5g_action_channel"], fields["Z5g_dlEarfcn"], fields["Nr_fcn"]),
			PCI:       firstNonEmpty(fields["nr5g_pci"], fields["Nr_pci"]),
			CellID:    firstNonEmpty(fields["nr5g_cell_id"], fields["Z5g_CELL_ID"], fields["Nr_cell_id"]),
			RSRP:      parseFirstSignalFloat(true, fields["nr_rsrp"], fields["Z5g_rsrp"], fields["Nr_signal_strength"]),
			RSRQ:      parseFirstSignalFloat(true, fields["nr_rsrq"], fields["Z5g_rsrq"]),
			SINR:      parseFirstSignalFloat(false, fields["Z5g_SINR"], fields["Z5g_snr"], fields["Nr_snr"]),
			RSSI:      parseSignalFloat(fields["nr_rssi"], true),
		},
		Traffic: TrafficInfo{
			RealtimeRxBytes:       parseOptionalFloat(fields["realtime_rx_bytes"]),
			RealtimeTxBytes:       parseOptionalFloat(fields["realtime_tx_bytes"]),
			RealtimeSeconds:       parseOptionalFloat(fields["realtime_time"]),
			RealtimeRxBytesPerSec: parseOptionalFloat(fields["realtime_rx_thrpt"]),
			RealtimeTxBytesPerSec: parseOptionalFloat(fields["realtime_tx_thrpt"]),
			MonthlyRxBytes:        parseOptionalFloat(fields["monthly_rx_bytes"]),
			MonthlyTxBytes:        parseOptionalFloat(fields["monthly_tx_bytes"]),
			MonthlySeconds:        parseOptionalFloat(fields["monthly_time"]),
			TotalRxBytes:          parseOptionalFloat(fields["total_rx_bytes"]),
			TotalTxBytes:          parseOptionalFloat(fields["total_tx_bytes"]),
			TotalSeconds:          parseOptionalFloat(fields["total_time"]),
		},
		Wifi: WifiInfo{
			ClientsTotal: parseOptionalFloat(fields["wifi_access_sta_num"]),
			ClientsChip1: parseOptionalFloat(fields["wifi_chip1_ssid1_access_sta_num"]),
			ClientsChip2: parseOptionalFloat(fields["wifi_chip2_ssid1_access_sta_num"]),
		},
	}

	populateConnectionFlags(&snapshot.Cellular)
	populateRoamingFlag(fields["simcard_roam"], &snapshot.Cellular)
	populateCAFlag(&snapshot.Cellular)
	populateWifiEnabled(fields, &snapshot.Wifi)
	snapshot.NeighborCells = parseNeighborCells(fields["neighbor_cell_info"])
	wifiClients, hasWifiClients := parseClientDevices(fields["station_list"], "wifi")
	lanClients, hasLANClients := parseClientDevices(fields["lan_station_list"], "lan")
	snapshot.Clients = append(wifiClients, lanClients...)
	if hasLANClients {
		snapshot.LANClients = OptionalFloat{Value: float64(len(lanClients)), Valid: true}
	}
	if !snapshot.Wifi.ClientsTotal.Valid && hasWifiClients {
		snapshot.Wifi.ClientsTotal = OptionalFloat{Value: float64(len(wifiClients)), Valid: true}
	}
	snapshot.Thermals = parseThermalReadings(fields)
	snapshot.ThermalLevels = parseThermalLevels(fields)
	return snapshot
}

func populateConnectionFlags(cellular *CellularInfo) {
	if cellular.PPPStatus != "" {
		cellular.HasConnected = true
		lower := strings.ToLower(cellular.PPPStatus)
		cellular.Connected = lower == "ppp_connected" || lower == "ipv6_connected" || lower == "ipv4_ipv6_connected"
		return
	}
	if cellular.WanConnectStatus != "" {
		cellular.HasConnected = true
		lower := strings.ToLower(cellular.WanConnectStatus)
		cellular.Connected = lower == "connected" || lower == "1" || strings.Contains(lower, "connected") && !strings.Contains(lower, "disconnected")
		return
	}
	if cellular.DHCPWanStatus != "" {
		cellular.HasConnected = true
		cellular.Connected = cellular.DHCPWanStatus == "1"
	}
}

func populateRoamingFlag(raw string, cellular *CellularInfo) {
	cleaned := strings.ToLower(cleanText(raw))
	if cleaned == "" {
		return
	}
	cellular.HasRoaming = true
	cellular.Roaming = cleaned == "roam" || cleaned == "r" || cleaned == "1" || cleaned == "true"
}

func populateCAFlag(cellular *CellularInfo) {
	lower := strings.ToLower(cellular.CAStatus)
	if lower == "" {
		return
	}
	cellular.HasCAStatus = true
	cellular.CAActive = lower == "ca_activated" || lower == "1" || lower == "active" || lower == "on"
}

func populateWifiEnabled(fields map[string]string, wifi *WifiInfo) {
	if raw := cleanText(fields["wifi_onoff_state"]); raw != "" {
		wifi.HasEnabled = true
		wifi.Enabled = raw == "1" || strings.EqualFold(raw, "on") || strings.EqualFold(raw, "true")
		return
	}
	if raw := cleanText(fields["RadioOff"]); raw != "" {
		wifi.HasEnabled = true
		wifi.Enabled = raw == "1"
	}
}

func parseThermalReadings(fields map[string]string) []ThermalReading {
	sensors := []struct {
		key  string
		name string
	}{
		{key: "pm_sensor_mdm", name: "modem"},
		{key: "pm_modem_5g", name: "modem_5g"},
		{key: "pm_sensor_pa1", name: "pa1"},
		{key: "wifi_chip_temp", name: "wifi_chip"},
		{key: "battery_temp", name: "battery"},
	}
	readings := make([]ThermalReading, 0, len(sensors))
	for _, sensor := range sensors {
		parsed := parseOptionalFloat(fields[sensor.key])
		if !parsed.Valid {
			continue
		}
		temp := parsed.Value
		if temp > 200 {
			temp = temp / 1000.0
		}
		if temp < -40 || temp > 200 {
			continue
		}
		readings = append(readings, ThermalReading{
			Sensor:      sensor.name,
			TempCelsius: temp,
		})
	}
	return readings
}

func parseThermalLevels(fields map[string]string) []ThermalLevel {
	sensors := []struct {
		key  string
		name string
	}{
		{key: "therm_pa_level", name: "pa"},
		{key: "therm_pa_frl_level", name: "pa_frl"},
		{key: "therm_tj_level", name: "tj"},
	}
	levels := make([]ThermalLevel, 0, len(sensors))
	for _, sensor := range sensors {
		parsed := parseOptionalFloat(fields[sensor.key])
		if !parsed.Valid {
			continue
		}
		levels = append(levels, ThermalLevel{
			Sensor: sensor.name,
			Level:  parsed.Value,
		})
	}
	return levels
}

func cleanText(raw string) string {
	cleaned := strings.TrimSpace(raw)
	switch strings.ToLower(cleaned) {
	case "", "--", "n/a", "na", "null", "undefined", "none":
		return ""
	default:
		return cleaned
	}
}

func firstNonEmpty(values ...string) string {
	for _, candidate := range values {
		if cleaned := cleanText(candidate); cleaned != "" {
			return cleaned
		}
	}
	return ""
}

func formatBand(prefix string, raw string) string {
	cleaned := cleanText(raw)
	if cleaned == "" {
		return ""
	}
	if isAllDigits(cleaned) {
		return prefix + cleaned
	}
	return cleaned
}

func isAllDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func parseFirstOptionalFloat(values ...string) OptionalFloat {
	for _, candidate := range values {
		if parsed := parseOptionalFloat(candidate); parsed.Valid {
			return parsed
		}
	}
	return OptionalFloat{}
}

func parseNeighborCells(raw string) []NeighborCell {
	cleaned := cleanText(raw)
	if cleaned == "" {
		return nil
	}
	decoder := json.NewDecoder(strings.NewReader(cleaned))
	decoder.UseNumber()
	var items []map[string]any
	if err := decoder.Decode(&items); err != nil {
		return nil
	}
	cells := make([]NeighborCell, 0, len(items))
	for _, item := range items {
		band := cleanText(anyToString(item["band"]))
		earfcn := cleanText(anyToString(item["earfcn"]))
		pci := cleanText(anyToString(item["pci"]))
		if band == "" && earfcn == "" && pci == "" {
			continue
		}
		cells = append(cells, NeighborCell{
			Band:   band,
			EARFCN: earfcn,
			PCI:    pci,
			RSRP:   parseSignalFloat(anyToString(item["rsrp"]), true),
			RSRQ:   parseSignalFloat(anyToString(item["rsrq"]), true),
			SINR:   parseSignalFloat(anyToString(item["sinr"]), false),
		})
	}
	return cells
}

func parseClientDevices(raw string, accessType string) ([]ClientDevice, bool) {
	cleaned := cleanText(raw)
	if cleaned == "" {
		return nil, false
	}
	decoder := json.NewDecoder(strings.NewReader(cleaned))
	decoder.UseNumber()
	var items []map[string]any
	if err := decoder.Decode(&items); err != nil {
		return nil, false
	}
	clients := make([]ClientDevice, 0, len(items))
	for _, item := range items {
		mac := strings.ToLower(cleanText(anyToString(item["mac_addr"])))
		ipAddr := cleanText(anyToString(item["ip_addr"]))
		hostname := cleanText(anyToString(item["hostname"]))
		if mac == "" && ipAddr == "" && hostname == "" {
			continue
		}
		clients = append(clients, ClientDevice{
			AccessType: accessType,
			MAC:        mac,
			IP:         ipAddr,
			Hostname:   hostname,
		})
	}
	return clients, true
}

func anyToString(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	case json.Number:
		return typed.String()
	case bool:
		return strconv.FormatBool(typed)
	default:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return ""
		}
		return string(encoded)
	}
}

func parseOptionalFloat(raw string) OptionalFloat {
	cleaned := cleanText(raw)
	if cleaned == "" {
		return OptionalFloat{}
	}
	cleaned = stripNumericSuffix(cleaned)
	if cleaned == "" {
		return OptionalFloat{}
	}
	val, err := strconv.ParseFloat(cleaned, 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
		return OptionalFloat{}
	}
	return OptionalFloat{Value: val, Valid: true}
}

func parseSignalFloat(raw string, mustBeNegative bool) OptionalFloat {
	parsed := parseOptionalFloat(raw)
	if !parsed.Valid {
		return OptionalFloat{}
	}
	// The modem also reports 16- and 32-bit integer limits for unavailable signals.
	magnitude := math.Abs(parsed.Value)
	if magnitude == 255 || magnitude > 500 {
		return OptionalFloat{}
	}
	if mustBeNegative && parsed.Value >= 0 {
		return OptionalFloat{}
	}
	return parsed
}

func parseFirstSignalFloat(mustBeNegative bool, values ...string) OptionalFloat {
	for _, candidate := range values {
		if parsed := parseSignalFloat(candidate, mustBeNegative); parsed.Valid {
			return parsed
		}
	}
	return OptionalFloat{}
}

func stripNumericSuffix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	parts := strings.Fields(trimmed)
	if len(parts) == 0 {
		return ""
	}
	num := parts[0]
	num = strings.TrimSuffix(num, "dBm")
	num = strings.TrimSuffix(num, "dB")
	num = strings.TrimSuffix(num, "°C")
	num = strings.TrimSuffix(num, "C")
	num = strings.TrimSuffix(num, "%")
	return strings.TrimSpace(num)
}
