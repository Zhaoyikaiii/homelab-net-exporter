package f50

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/config"
)

func TestComputeLoginPassword(tst *testing.T) {
	digest := ComputeLoginPassword("admin", "nonce-123")
	expected := SHA256Upper(SHA256Upper("admin") + "nonce-123")
	if digest != expected {
		tst.Fatalf("unexpected login digest: got %s want %s", digest, expected)
	}
	if digest != strings.ToUpper(digest) || len(digest) != 64 {
		tst.Fatalf("expected 64-char uppercase hex digest, got %q", digest)
	}
}

func TestClientCollectPublicOnly(tst *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		if req.URL.Path != goformGetPath {
			tst.Fatalf("unexpected path: %s", req.URL.Path)
		}
		if !strings.HasSuffix(req.Header.Get("Referer"), "/index.html") {
			tst.Fatalf("missing Referer header: %q", req.Header.Get("Referer"))
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"opms_wan_mode":         "PPP",
			"opms_wan_auto_mode":    "PPP",
			"modem_main_state":      "modem_init_complete",
			"network_provider":      "中国移动",
			"new_version_state":     "version_has_new_optional_software",
			"current_upgrade_state": "fota_idle",
			"cr_version":            "MU300_ZYV1.0.0B13",
			"wa_inner_version":      "F50_FLYMODEM_ZYV1.0.0B13",
			"web_version":           "F50_FLYMODEM_ZYV1.0.0B13",
			"model_name":            "F50",
			"loginfo":               "no",
			"psw_fail_num_str":      "5",
			"login_lock_time":       "0",
			"puknumber":             10,
			"pinnumber":             3,
			"pin_status":            0,
		})
	}))
	defer server.Close()

	client, err := NewClient(config.F50Config{Enabled: true, BaseURL: server.URL}, 2*time.Second)
	if err != nil {
		tst.Fatalf("NewClient failed: %v", err)
	}
	snapshot, err := client.Collect(context.Background())
	if err != nil {
		tst.Fatalf("Collect failed: %v", err)
	}
	if snapshot.Authenticated {
		tst.Fatal("expected Authenticated=false in public mode")
	}
	if snapshot.Device.ModelName != "F50" || snapshot.Device.NetworkProvider != "中国移动" {
		tst.Fatalf("unexpected device info: %+v", snapshot.Device)
	}
	if !snapshot.Auth.PinStatus.Valid || snapshot.Auth.PinStatus.Value != 0 {
		tst.Fatalf("unexpected pin status: %+v", snapshot.Auth.PinStatus)
	}
	if !snapshot.Auth.PasswordAttemptsRemaining.Valid || snapshot.Auth.PasswordAttemptsRemaining.Value != 5 {
		tst.Fatalf("unexpected password attempts: %+v", snapshot.Auth.PasswordAttemptsRemaining)
	}
}

func TestClientCollectAuthenticated(tst *testing.T) {
	const (
		password = "f50-secret"
		nonceLD  = "test-ld-nonce"
	)
	expectedDigest := ComputeLoginPassword(password, nonceLD)
	var loginCalls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		if req.URL.Path == goformSetPath {
			loginCalls.Add(1)
			if err := req.ParseForm(); err != nil {
				tst.Fatal(err)
			}
			if req.Form.Get("goformId") != "LOGIN" || req.Form.Get("password") != expectedDigest {
				_ = json.NewEncoder(writer).Encode(map[string]string{"result": "3"})
				return
			}
			http.SetCookie(writer, &http.Cookie{Name: "zwsd", Value: "session-ok", Path: "/"})
			_ = json.NewEncoder(writer).Encode(map[string]string{"result": "0"})
			return
		}

		cookie, err := req.Cookie("zwsd")
		loggedIn := err == nil && cookie.Value == "session-ok"
		cmdParam := req.URL.Query().Get("cmd")

		if strings.Contains(cmdParam, "LD") {
			logStatus := "no"
			if loggedIn {
				logStatus = "ok"
			}
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"model_name":       "F50",
				"network_provider": "中国移动",
				"modem_main_state": "modem_init_complete",
				"opms_wan_mode":    "PPP",
				"loginfo":          logStatus,
				"LD":               nonceLD,
				"login_lock_time":  "0",
			})
			return
		}
		if !loggedIn {
			_ = json.NewEncoder(writer).Encode(map[string]string{"loginfo": "no"})
			return
		}
		if strings.Contains(cmdParam, "realtime_rx_bytes") {
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"loginfo":                         "ok",
				"signalbar":                       "5",
				"network_type":                    "SA",
				"ppp_status":                      "ppp_connected",
				"simcard_roam":                    "Home",
				"wan_lte_ca":                      "ca_activated",
				"wan_ipaddr":                      "10.20.30.40",
				"realtime_rx_bytes":               "1048576",
				"realtime_tx_bytes":               "524288",
				"realtime_time":                   "3600",
				"realtime_rx_thrpt":               "125000",
				"realtime_tx_thrpt":               "25000",
				"monthly_rx_bytes":                "9999999",
				"monthly_tx_bytes":                "1111111",
				"wifi_onoff_state":                "1",
				"wifi_access_sta_num":             "2",
				"wifi_chip1_ssid1_access_sta_num": "1",
				"wifi_chip2_ssid1_access_sta_num": "1",
			})
			return
		}
		if strings.Contains(cmdParam, "Z5g_rsrp") {
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"nr5g_action_band": "n41",
				"nr5g_pci":         "312",
				"nr5g_cell_id":     "123456",
				"Z5g_rsrp":         "-82 dBm",
				"Z5g_rsrq":         "-11",
				"Z5g_SINR":         "21.5",
				"lte_rsrp":         "--",
				"lte_snr":          "255",
			})
			return
		}
		if strings.Contains(cmdParam, "network_information") {
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"Lte_ca_status": "on",
				"Nr_bands":      41,
				"Nr_fcn":        500000,
				"Nr_pci":        123,
				"Nr_cell_id":    1234567890,
				"Nr_snr":        16,
				"network_type":  20,
			})
			return
		}
		if strings.Contains(cmdParam, "neighbor_cell_info") {
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"neighbor_cell_info": []map[string]any{
					{"band": "41", "earfcn": "500000", "pci": "101", "rsrp": "-74", "rsrq": "-11", "sinr": "10"},
				},
			})
			return
		}
		if strings.Contains(cmdParam, "station_list") {
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"station_list": []map[string]any{
					{"mac_addr": "02:00:00:00:00:01", "hostname": "Phone", "ip_addr": "192.168.0.5"},
				},
				"lan_station_list": []map[string]any{
					{"mac_addr": "02:00:00:00:00:02", "hostname": "OpenWrt", "ip_addr": "192.168.0.10"},
				},
			})
			return
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"pm_sensor_mdm":  "46200",
			"pm_modem_5g":    "48.5",
			"wifi_chip_temp": "41",
			"therm_pa_level": "1",
		})
	}))
	defer server.Close()

	client, err := NewClient(config.F50Config{Enabled: true, BaseURL: server.URL, Password: password}, 2*time.Second)
	if err != nil {
		tst.Fatalf("NewClient failed: %v", err)
	}
	snapshot, err := client.Collect(context.Background())
	if err != nil {
		tst.Fatalf("Collect failed: %v", err)
	}
	if !snapshot.Authenticated || !snapshot.Cellular.Connected || !snapshot.Cellular.CAActive {
		tst.Fatalf("unexpected cellular state: %+v", snapshot.Cellular)
	}
	if snapshot.Cellular.NetworkType != "SA" {
		tst.Fatalf("expected numeric network_type from network_information not to overwrite SA, got %q", snapshot.Cellular.NetworkType)
	}
	if !snapshot.Radio5G.RSRP.Valid || snapshot.Radio5G.RSRP.Value != -82 {
		tst.Fatalf("unexpected 5G RSRP: %+v", snapshot.Radio5G.RSRP)
	}
	if !snapshot.Radio5G.SINR.Valid || math.Abs(snapshot.Radio5G.SINR.Value-21.5) > 1e-6 {
		tst.Fatalf("unexpected 5G SINR: %+v", snapshot.Radio5G.SINR)
	}
	if len(snapshot.NeighborCells) != 1 || snapshot.NeighborCells[0].PCI != "101" {
		tst.Fatalf("unexpected neighbor cells: %+v", snapshot.NeighborCells)
	}
	if len(snapshot.Clients) != 2 || !snapshot.LANClients.Valid || snapshot.LANClients.Value != 1 {
		tst.Fatalf("unexpected clients: %+v lan=%+v", snapshot.Clients, snapshot.LANClients)
	}
	if snapshot.Radio4G.RSRP.Valid || snapshot.Radio4G.SNR.Valid {
		tst.Fatalf("expected sentinel LTE values to be ignored: %+v", snapshot.Radio4G)
	}
	if !snapshot.Traffic.RealtimeRxBytesPerSec.Valid || snapshot.Traffic.RealtimeRxBytesPerSec.Value != 125000 {
		tst.Fatalf("unexpected realtime rx throughput: %+v", snapshot.Traffic.RealtimeRxBytesPerSec)
	}
	if len(snapshot.Thermals) != 3 || math.Abs(snapshot.Thermals[0].TempCelsius-46.2) > 1e-6 {
		tst.Fatalf("unexpected thermals: %+v", snapshot.Thermals)
	}
	if len(snapshot.ThermalLevels) != 1 || snapshot.ThermalLevels[0].Level != 1 {
		tst.Fatalf("unexpected thermal levels: %+v", snapshot.ThermalLevels)
	}
	if _, err := client.Collect(context.Background()); err != nil {
		tst.Fatalf("second Collect failed: %v", err)
	}
	if loginCalls.Load() != 1 {
		tst.Fatalf("expected cookie session reuse with 1 login, got %d", loginCalls.Load())
	}
}

func TestClientBadPasswordBackoff(tst *testing.T) {
	var loginCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		if req.URL.Path == goformSetPath {
			loginCalls.Add(1)
			_ = json.NewEncoder(writer).Encode(map[string]string{"result": "3"})
			return
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"model_name":      "F50",
			"loginfo":         "no",
			"LD":              "nonce",
			"login_lock_time": "0",
		})
	}))
	defer server.Close()

	client, err := NewClient(config.F50Config{Enabled: true, BaseURL: server.URL, Password: "wrong"}, 2*time.Second)
	if err != nil {
		tst.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	client.nowFn = func() time.Time { return now }

	snapshot, err := client.Collect(context.Background())
	if err == nil {
		tst.Fatal("expected auth error on wrong password")
	}
	if snapshot.Device.ModelName != "F50" || snapshot.Authenticated {
		tst.Fatalf("expected public snapshot on auth failure: %+v", snapshot)
	}
	_, err = client.Collect(context.Background())
	if err == nil {
		tst.Fatal("expected backoff error on second collect")
	}
	if loginCalls.Load() != 1 {
		tst.Fatalf("expected backoff to prevent second login attempt, got %d", loginCalls.Load())
	}
}

func TestParseFieldsFlymodemNetworkInformation(tst *testing.T) {
	merged := map[string]string{
		"loginfo":              "ok",
		"model_name":           "F50",
		"hardware_version":     "MU300HW1.0",
		"network_provider":     "中国移动",
		"network_type":         "5G",
		"ppp_status":           "ipv4_ipv6_connected",
		"wan_apn":              "cmnet",
		"pdp_type":             "IPv4v6",
		"ipv6_pdp_type":        "IPv4v6",
		"performance_mode":     "0",
		"usb_port_switch":      "0",
		"usb_network_protocal": "0",
		"Z5g_rsrp":             "-71",
		"neighbor_cell_info":   `[{"band":"41","earfcn":"500000","pci":"101","rsrp":"-74","rsrq":"-11","sinr":"10"},{"band":"78","earfcn":"630000","pci":"202","rsrp":"-96","rsrq":"-12","sinr":"0"}]`,
		"station_list":         `[{"mac_addr":"02:00:00:00:00:01","hostname":"Phone","ip_addr":"192.168.0.5"}]`,
		"lan_station_list":     `[{"mac_addr":"02:00:00:00:00:02","hostname":"OpenWrt","ip_addr":"192.168.0.10"}]`,
	}
	mergeNetworkInfoFields(merged, map[string]string{
		"Lte_ca_status":      "on",
		"Nr_fcn":             "500000",
		"Nr_pci":             "123",
		"Nr_bands":           "41",
		"Nr_cell_id":         "1234567890",
		"Nr_signal_strength": "-71",
		"Nr_snr":             "16",
		"nr_rsrp":            "-73",
		"nr_rsrq":            "-5",
		"network_type":       "20",
	})
	snapshot := ParseFields(merged, time.Unix(1700000000, 0))
	if snapshot.Cellular.NetworkType != "5G" {
		tst.Fatalf("expected network_type 5G, got %q", snapshot.Cellular.NetworkType)
	}
	if !snapshot.Cellular.CAActive {
		tst.Fatalf("expected Lte_ca_status=on to set CAActive=true")
	}
	if snapshot.Cellular.APN != "cmnet" || snapshot.Device.HardwareVersion != "MU300HW1.0" {
		tst.Fatalf("unexpected apn/hw: apn=%q hw=%q", snapshot.Cellular.APN, snapshot.Device.HardwareVersion)
	}
	if snapshot.Radio5G.Band != "n41" || snapshot.Radio5G.PCI != "123" || snapshot.Radio5G.CellID != "1234567890" || snapshot.Radio5G.Channel != "500000" {
		tst.Fatalf("unexpected 5G cell info: %+v", snapshot.Radio5G)
	}
	if !snapshot.Radio5G.RSRP.Valid || snapshot.Radio5G.RSRP.Value != -73 {
		tst.Fatalf("unexpected 5G RSRP: %+v", snapshot.Radio5G.RSRP)
	}
	if !snapshot.Radio5G.RSRQ.Valid || snapshot.Radio5G.RSRQ.Value != -5 {
		tst.Fatalf("unexpected 5G RSRQ: %+v", snapshot.Radio5G.RSRQ)
	}
	if !snapshot.Radio5G.SINR.Valid || snapshot.Radio5G.SINR.Value != 16 {
		tst.Fatalf("unexpected 5G SINR: %+v", snapshot.Radio5G.SINR)
	}
	if len(snapshot.NeighborCells) != 2 || !snapshot.NeighborCells[1].SINR.Valid || snapshot.NeighborCells[1].SINR.Value != 0 {
		tst.Fatalf("unexpected neighbor cells: %+v", snapshot.NeighborCells)
	}
	if len(snapshot.Clients) != 2 || !snapshot.LANClients.Valid || snapshot.LANClients.Value != 1 {
		tst.Fatalf("unexpected client list: %+v lan=%+v", snapshot.Clients, snapshot.LANClients)
	}
}

func TestParseFieldsSignalSentinels(tst *testing.T) {
	for _, raw := range []string{"255", "-255", "32767", "-32768", "2147483647", "-2147483648", "500.1", "-500.1"} {
		tst.Run(raw, func(tst *testing.T) {
			fields := map[string]string{"Z5g_SINR": raw, "nr_rsrp": raw, "nr_rsrq": raw}
			radio := ParseFields(fields, time.Time{}).Radio5G
			if radio.SINR.Valid || radio.RSRP.Valid || radio.RSRQ.Valid {
				tst.Fatalf("unexpected signal for %s: %+v", raw, radio)
			}
			fields["Nr_snr"] = "-3.5 dB"
			fields["Z5g_rsrp"] = "-89 dBm"
			fields["Z5g_rsrq"] = "-9.5 dB"
			radio = ParseFields(fields, time.Time{}).Radio5G
			if radio.SINR != (OptionalFloat{-3.5, true}) || radio.RSRP != (OptionalFloat{-89, true}) || radio.RSRQ != (OptionalFloat{-9.5, true}) {
				tst.Fatalf("unexpected fallback signals: %+v", radio)
			}
		})
	}
	for _, tc := range []struct {
		raw  string
		want float64
	}{{"-6", -6}, {"0", 0}, {"21.5 dB", 21.5}} {
		if got := parseSignalFloat(tc.raw, false); got != (OptionalFloat{tc.want, true}) {
			tst.Errorf("SINR %q: got %+v, want %v", tc.raw, got, tc.want)
		}
	}
}
