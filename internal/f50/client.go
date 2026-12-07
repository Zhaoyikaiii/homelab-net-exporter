package f50

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/config"
)

const (
	goformGetPath       = "/goform/goform_get_cmd_process"
	goformSetPath       = "/goform/goform_set_cmd_process"
	defaultAuthBackoff  = 5 * time.Minute
	maxResponseBodySize = 1 << 20
)

var (
	publicCmds = []string{
		"modem_main_state", "pin_status", "opms_wan_mode", "opms_wan_auto_mode",
		"loginfo", "new_version_state", "current_upgrade_state",
		"puknumber", "pinnumber", "psw_fail_num_str", "login_lock_time",
		"cr_version", "wa_inner_version", "web_version", "model_name", "network_provider", "LD",
	}
	statusCmds = []string{
		"loginfo", "signalbar", "network_type", "network_provider", "ppp_status",
		"wan_connect_status", "dhcp_wan_status", "simcard_roam", "wan_lte_ca",
		"wan_ipaddr", "ipv6_wan_ipaddr", "lan_ipaddr", "wan_apn", "pdp_type", "ipv6_pdp_type",
		"hardware_version", "performance_mode", "usb_port_switch", "usb_network_protocal",
		"ppp_dial_conn_fail_counter", "ppp_dial_fail_times",
		"realtime_tx_bytes", "realtime_rx_bytes", "realtime_time",
		"realtime_tx_thrpt", "realtime_rx_thrpt",
		"monthly_rx_bytes", "monthly_tx_bytes", "monthly_time",
		"total_rx_bytes", "total_tx_bytes", "total_time",
		"wifi_onoff_state", "RadioOff", "wifi_access_sta_num",
		"wifi_chip1_ssid1_access_sta_num", "wifi_chip2_ssid1_access_sta_num",
		"battery_temp",
	}
	signalCmds = []string{
		"network_type", "rssi", "rscp", "ecio",
		"lte_rsrp", "lte_rsrq", "lte_snr", "lte_pci", "cell_id",
		"wan_active_band", "wan_active_channel",
		"lte_ca_pcell_band", "lte_ca_pcell_bandwidth", "lte_ca_pcell_arfcn",
		"lte_ca_scell_band", "wan_lte_ca", "Lte_ca_status",
		"Z5g_rsrp", "Z5g_rsrq", "Z5g_snr", "Z5g_SINR", "Z5g_CELL_ID", "Z5g_dlEarfcn", "ZCELLINFO_band",
		"nr5g_pci", "nr5g_action_band", "nr5g_cell_id", "nr5g_action_channel",
	}
	networkInfoCmds = []string{
		"network_information", "Lte_ca_status",
	}
	neighborCmds = []string{
		"neighbor_cell_info",
	}
	clientListCmds = []string{
		"station_list", "lan_station_list",
	}
	thermalCmds = []string{
		"wifi_chip_temp", "therm_pa_level", "therm_pa_frl_level", "therm_tj_level",
		"pm_sensor_pa1", "pm_sensor_mdm", "pm_modem_5g",
	}
)

// Client scrapes telemetry from the ZTE F50 HTTP goform API.
type Client struct {
	baseURL    string
	password   string
	httpClient *http.Client
	nowFn      func() time.Time

	mu               sync.Mutex
	authBackoffUntil time.Time
	lastAuthErr      string
}

// NewClient constructs an F50 HTTP client with cookie persistence.
func NewClient(cfg config.F50Config, timeout time.Duration) (*Client, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("f50 base_url is empty")
	}
	if _, err := url.ParseRequestURI(baseURL); err != nil {
		return nil, fmt.Errorf("invalid f50 base_url %q: %w", baseURL, err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create cookie jar: %w", err)
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &Client{
		baseURL:  baseURL,
		password: cfg.Password,
		httpClient: &http.Client{
			Timeout:   timeout,
			Jar:       jar,
			Transport: transport,
		},
		nowFn: time.Now,
	}, nil
}

// SHA256Upper computes uppercase hexadecimal SHA-256 matching ZTE F50 web UI hashing.
func SHA256Upper(input string) string {
	normalized := strings.ReplaceAll(input, "\r\n", "\n")
	sum := sha256.Sum256([]byte(normalized))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// ComputeLoginPassword computes the ZTE F50 SHA-256 login digest for a password and LD nonce.
func ComputeLoginPassword(password string, loginData string) string {
	return SHA256Upper(SHA256Upper(password) + loginData)
}

// Collect fetches public telemetry and, when authenticated or given a password, full cellular and thermal telemetry.
func (client *Client) Collect(ctx context.Context) (Snapshot, error) {
	client.mu.Lock()
	defer client.mu.Unlock()

	merged, err := client.fetchCmds(ctx, publicCmds)
	if err != nil {
		return Snapshot{}, err
	}

	var authErr error
	if !strings.EqualFold(cleanText(merged["loginfo"]), "ok") && client.password != "" {
		authErr = client.loginWithBackoff(ctx, merged)
		if authErr == nil {
			merged["loginfo"] = "ok"
		}
	}

	if strings.EqualFold(cleanText(merged["loginfo"]), "ok") {
		if err := client.fetchAuthenticatedTelemetry(ctx, merged); err != nil {
			return ParseFields(merged, client.nowFn()), err
		}
	}

	snapshot := ParseFields(merged, client.nowFn())
	if authErr != nil {
		snapshot.AuthError = authErr.Error()
	}
	return snapshot, authErr
}

func (client *Client) fetchAuthenticatedTelemetry(ctx context.Context, merged map[string]string) error {
	statusFields, err := client.fetchCmds(ctx, statusCmds)
	if err != nil {
		return err
	}
	if !strings.EqualFold(cleanText(statusFields["loginfo"]), "ok") && client.password != "" {
		ldFields, ldErr := client.fetchCmds(ctx, []string{"LD", "login_lock_time"})
		if ldErr != nil {
			return ldErr
		}
		if loginErr := client.loginWithBackoff(ctx, ldFields); loginErr != nil {
			merged["loginfo"] = "no"
			return loginErr
		}
		statusFields, err = client.fetchCmds(ctx, statusCmds)
		if err != nil {
			return err
		}
	}
	mergeFields(merged, statusFields)

	if !strings.EqualFold(cleanText(merged["loginfo"]), "ok") {
		return nil
	}

	signalFields, err := client.fetchCmds(ctx, signalCmds)
	if err != nil {
		return err
	}
	mergeFields(merged, signalFields)

	networkInfoFields, err := client.fetchCmds(ctx, networkInfoCmds)
	if err != nil {
		return err
	}
	mergeNetworkInfoFields(merged, networkInfoFields)

	neighborFields, err := client.fetchCmds(ctx, neighborCmds)
	if err != nil {
		return err
	}
	mergeFields(merged, neighborFields)

	clientListFields, err := client.fetchCmds(ctx, clientListCmds)
	if err != nil {
		return err
	}
	mergeFields(merged, clientListFields)

	thermalFields, err := client.fetchCmds(ctx, thermalCmds)
	if err != nil {
		return err
	}
	mergeFields(merged, thermalFields)
	return nil
}

func (client *Client) loginWithBackoff(ctx context.Context, publicFields map[string]string) error {
	now := client.nowFn()
	if now.Before(client.authBackoffUntil) {
		return fmt.Errorf("f50 login paused until %s: %s", client.authBackoffUntil.Format(time.RFC3339), client.lastAuthErr)
	}
	if lockSec := parseOptionalFloat(publicFields["login_lock_time"]); lockSec.Valid && lockSec.Value > 0 {
		duration := time.Duration(lockSec.Value) * time.Second
		client.authBackoffUntil = now.Add(duration)
		client.lastAuthErr = fmt.Sprintf("router login locked for %.0fs", lockSec.Value)
		return fmt.Errorf("f50 %s", client.lastAuthErr)
	}

	loginData := cleanText(publicFields["LD"])
	if loginData == "" {
		ldResp, err := client.fetchCmds(ctx, []string{"LD"})
		if err != nil {
			return fmt.Errorf("fetch f50 login nonce: %w", err)
		}
		loginData = cleanText(ldResp["LD"])
	}

	form := url.Values{}
	form.Set("isTest", "false")
	form.Set("goformId", "LOGIN")
	form.Set("password", ComputeLoginPassword(client.password, loginData))

	endpoint := client.baseURL + goformSetPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("build f50 login request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", client.baseURL+"/index.html")
	req.Header.Set("Origin", client.baseURL)

	resp, err := client.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("f50 login request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize))
	if err != nil {
		return fmt.Errorf("read f50 login response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("f50 login unexpected status %d", resp.StatusCode)
	}
	fields, err := decodeFlatJSON(body)
	if err != nil {
		return fmt.Errorf("decode f50 login response: %w", err)
	}
	result := cleanText(fields["result"])
	switch result {
	case "0", "4":
		client.authBackoffUntil = time.Time{}
		client.lastAuthErr = ""
		return nil
	case "3":
		client.authBackoffUntil = now.Add(defaultAuthBackoff)
		client.lastAuthErr = "bad password (result=3)"
		return fmt.Errorf("f50 login rejected: %s", client.lastAuthErr)
	case "2":
		return fmt.Errorf("f50 login rejected: duplicate user session (result=2)")
	case "5":
		return fmt.Errorf("f50 login rejected: lcd login conflict (result=5)")
	default:
		return fmt.Errorf("f50 login failed (result=%q)", result)
	}
}

func (client *Client) fetchCmds(ctx context.Context, cmds []string) (map[string]string, error) {
	query := url.Values{}
	query.Set("isTest", "false")
	query.Set("cmd", strings.Join(cmds, ","))
	query.Set("multi_data", "1")

	endpoint := client.baseURL + goformGetPath + "?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build f50 get request: %w", err)
	}
	req.Header.Set("Referer", client.baseURL+"/index.html")

	resp, err := client.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("f50 get request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize))
	if err != nil {
		return nil, fmt.Errorf("read f50 response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("f50 unexpected status %d", resp.StatusCode)
	}
	return decodeFlatJSON(body)
}

func decodeFlatJSON(body []byte) (map[string]string, error) {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.UseNumber()
	var raw map[string]any
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	fields := make(map[string]string, len(raw))
	for key, val := range raw {
		switch typed := val.(type) {
		case nil:
			fields[key] = ""
		case string:
			fields[key] = typed
		case json.Number:
			fields[key] = typed.String()
		case bool:
			fields[key] = strconv.FormatBool(typed)
		default:
			encoded, err := json.Marshal(typed)
			if err == nil {
				fields[key] = string(encoded)
			}
		}
	}
	return fields, nil
}

func mergeFields(dst map[string]string, src map[string]string) {
	for key, val := range src {
		if val != "" || dst[key] == "" {
			dst[key] = val
		}
	}
}

func mergeNetworkInfoFields(dst map[string]string, src map[string]string) {
	for key, val := range src {
		if key == "network_type" && cleanText(dst["network_type"]) != "" && isAllDigits(cleanText(val)) {
			continue
		}
		if val != "" || dst[key] == "" {
			dst[key] = val
		}
	}
}
