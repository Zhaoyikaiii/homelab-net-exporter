# homelab-net-exporter

Lightweight Prometheus exporter, VictoriaMetrics pusher, and Grafana dashboard suite for homelab networking — currently supporting **Cudy OpenWrt** routers (`TR3000`) and **ZTE F50** 5G CPEs (CLI binary: `beat`).

![Four Grafana panels showing 5G and LTE signal strength and quality, cellular and USB throughput, and traffic totals](docs/images/f50-dashboard.png)

The [ZTE F50 dashboard](deploy/grafana/dashboards/03-f50-5g-cpe.json) compares radio conditions with throughput on the Cudy USB uplink. This preview shows one hour of synthetic telemetry rendered in Grafana. [Set up or import the dashboard](#dashboards-victoriametrics--grafana).

## Features

- **Cudy OpenWrt (SSH single-probe)**: board/firmware info, uptime, load, memory, root/tmp filesystems, per-CPU time, thermal zones, conntrack usage, attached USB link speeds, logical interfaces, per-device Rx/Tx byte/packet/error/drop counters, Wi-Fi radios and per-station RSSI/rate/airtime/bytes (enriched with DHCP hostnames & ARP IPs), `procd` services, and ICMP ping RTT/loss.
- **ZTE F50 5G CPE (HTTP goform API)**:
  - **Public mode** (no password required): reachability, model, firmware, carrier, WAN mode, modem state, SIM PIN & lockout counters.
  - **Authenticated mode** (`F50_PASSWORD`, `f50.password_file`, or local `.f50-password`): SHA-256 challenge login (`LD` nonce + cookie session reuse + bad-password backoff to avoid triggering F50 lockout), 5G NR / LTE serving-cell RSRP/RSRQ/SINR/band/ARFCN/PCI/CellID/CA (`network_information`), neighbor cell scan (`neighbor_cell_info`), attached Wi-Fi & USB LAN client inventory (`station_list` / `lan_station_list`), realtime/monthly/total traffic counters, and thermal sensors (when exposed by firmware).
  - Signal metrics skip unavailable readings, including the F50's 32-bit integer limits (`2147483647` and `-2147483648`), and values with magnitude above 500. A valid alternate radio field is used when available.
- **Prometheus + VictoriaMetrics dual output**:
  - Pull mode: HTTP `/metrics` (default `:9108/metrics`) and `/healthz`.
  - Push mode: direct push to VictoriaMetrics via gzip-compressed Prometheus text import (`/api/v1/import/prometheus`) or Snappy-compressed Prometheus Remote Write 1.0 (`/api/v1/write`).

## F50 USB reboot telemetry

Cudy's read-only SSH probe reads USB sysfs and the latest 200 matching kernel messages from `logread`. These metrics are available independently of the F50 WebUI.

| Metric | Meaning |
| --- | --- |
| `cudy_usb_device_devnum` | Current USB device number on the router. Select `{product="F50"}` to follow the modem across re-enumerations. |
| `cudy_usb_kernel_events_total` | Counts events across all USB ports. The `event` label is one of `disconnect`, `fullspeed_boot`, `highspeed_enum`, `superspeed_enum`, `cdc_ether_register`, `cdc_ether_unregister`, `over_current`, or `under_voltage`. |
| `cudy_usb_reboot_fingerprints_total` | Counts a disconnect followed by full-speed BootROM enumeration, then SuperSpeed (USB 3.0 companion bus) or high-speed (USB 2.0 same bus) enumeration and CDC Ethernet registration on the same physical port, all within 60 seconds. |
| `cudy_usb_last_reboot_kernel_uptime_seconds` | Router uptime at the registration that completed the latest fingerprint. Appears after the first match in each Cudy boot. |

Counters start with the visible log tail when the exporter starts and keep their totals across Cudy reboots. Events that rotate out between probes can be missed.

## Quick Start

Run one collection cycle and print Prometheus metrics to stdout:

```bash
go run ./cmd/beat -once -dump-metrics
```

Build and run as an exporter (`:9108/metrics`) pushing to VictoriaMetrics:

```bash
go build -o beat ./cmd/beat
VM_URL=http://127.0.0.1:8428 ./beat
```

Enable full F50 5G radio, traffic, and temperature metrics:

```bash
F50_PASSWORD='your-f50-webui-password' VM_URL=http://127.0.0.1:8428 ./beat
```

Use a custom YAML config (copy from `config.example.yaml`):

```bash
./beat -config ./beat.yaml
```

## Prometheus Scrape Config

```yaml
scrape_configs:
  - job_name: beat-routers
    scrape_interval: 15s
    static_configs:
      - targets: ['127.0.0.1:9108']
```

## VictoriaMetrics Push Modes

- `VM_URL=http://127.0.0.1:8428` (`format: auto`): pushes gzip-compressed Prometheus exposition text to `/api/v1/import/prometheus`.
- `VM_URL=http://127.0.0.1:8428/api/v1/write` or `VM_FORMAT=remote_write`: pushes Snappy-compressed Prometheus Remote Write 1.0 protobuf to `/api/v1/write`.

## Optional Cudy proxy telemetry

The existing SSH probe reads the selector's atomic JSON snapshot at `/tmp/us-home-health/state`. Beat never connects to the proxy controller or runs additional latency probes. Missing or invalid state omits this family without failing the Cudy scrape. The active node label is visible to dashboard viewers. Use display names without credentials.

The Cudy dashboard shows the selected node, the latest 30-second probe, cooling nodes, and automatic changes by reason. Full rankings use three samples every five minutes. Preferred nodes are below 300 ms and reserves are 300–400 ms inclusive. The tier counts reflect the last ranking, while cooldowns are evaluated at scrape time.

| Metric | Meaning |
|---|---|
| `cudy_proxy_active_timestamp_seconds{node}` | Latest observation of the selected node |
| `cudy_proxy_probe_success`, `cudy_proxy_delay_seconds` | Healthy if a positive delay was recorded within 90 seconds. Delay is absent otherwise. |
| `cudy_proxy_consecutive_failures`, `cudy_proxy_probe_failures_total` | Pending failures and cumulative failed health checks |
| `cudy_proxy_switches_total{reason}` | Changes due to `failover` or `ranking` |
| `cudy_proxy_cooldown_nodes`, `cudy_proxy_eligible_nodes{tier}` | Active exclusions and latest preferred/reserve counts |
| `cudy_proxy_{probe,ranking,last_switch}_timestamp_seconds` | Unix timestamps, zero before the first corresponding event |

Counters start when selector instrumentation is installed and reset when router tmpfs is cleared. No historical backfill is performed.

## Dashboards (VictoriaMetrics + Grafana)

Configure local credential mounts via `deploy/.env` (see `deploy/.env.example`), build the Linux exporter binary, and start the full stack (VictoriaMetrics `127.0.0.1:8428`, beat exporter `127.0.0.1:9108`, Grafana `127.0.0.1:3000`):

```bash
cp deploy/.env.example deploy/.env
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o build/beat-linux ./cmd/beat
docker compose -f deploy/docker-compose.yaml up -d --build
```

Open `http://127.0.0.1:3000` (anonymous viewer enabled; admin login `admin` / `admin`) to view the three dashboards under **HomeLab Network**:

- `deploy/grafana/dashboards/01-homelab-network-overview.json`: Cudy + F50 overview, `eth2` uplink bandwidth, ICMP latency/loss, Wi-Fi client throughput, CPU/memory/conntrack, and beat scrape/push health.
- `deploy/grafana/dashboards/02-cudy-router-wifi.json`: Cudy OpenWrt system breakdown, per-interface Rx/Tx and drop/error rates, Wi-Fi radio signal/noise, connected client table, RSSI and airtime trends.
- `deploy/grafana/dashboards/03-f50-5g-cpe.json` covers ZTE F50 5G NR / LTE RSRP/RSRQ/SINR, serving cell metadata, the 5G neighbor cell table and RSRP comparison, direct Wi-Fi/USB LAN clients, cellular vs `eth2` throughput, monthly traffic, Cudy-to-F50 USB/ICMP link health, USB reboot fingerprints, and USB device number history.

To import the F50 dashboard into an existing Grafana instance, download the [F50 dashboard JSON](deploy/grafana/dashboards/03-f50-5g-cpe.json), open **Dashboards → New → Import**, upload the file, and select **Import**. Use the **Data Source** dropdown on the dashboard to select the Prometheus or VictoriaMetrics data source that holds your exporter metrics. All three dashboards use the `${datasource}` Prometheus variable.

### Provisioned Alert Rules

Grafana Unified Alerting rules for Cudy proxy stability live in `deploy/grafana/provisioning/alerting/cudy-proxy-alerts.yaml` (evaluated every 30s against VictoriaMetrics, linked to panels in `02-cudy-router-wifi.json`, with `noDataState: OK` so Mac sleep does not trigger false alarms):

- **Cudy Proxy Probe Down** (`critical`, `1m`): `cudy_proxy_probe_success < 1`
- **Cudy Proxy Probe Flapping** (`warning`, `1m`): `increase(cudy_proxy_probe_failures_total[15m]) > 2`
- **Cudy Proxy Frequent Failover** (`warning`, `0s`): `increase(cudy_proxy_switches_total{reason="failover"}[15m]) > 1`
- **Cudy Proxy High Latency** (`warning`, `3m`): `cudy_proxy_delay_seconds > 0.4`
- **Cudy Proxy Cooldown Surge** (`warning`, `1m`): `cudy_proxy_cooldown_nodes > 2`
- **Cudy Proxy Probe Stale** (`warning`, `1m`): `time() - (cudy_proxy_probe_timestamp_seconds > 0) > 120`
- **Cudy Proxy Eligible Pool Low** (`warning`, `5m`): `sum(cudy_proxy_eligible_nodes{tier=~"preferred|reserve"}) < 5`

## Example PromQL Queries

```promql
# Cudy F50 uplink download/upload throughput (bytes/s)
rate(cudy_network_receive_bytes_total{device="eth2"}[1m])
rate(cudy_network_transmit_bytes_total{device="eth2"}[1m])

# Cudy -> F50 ICMP RTT (ms) & packet loss
cudy_ping_rtt_avg_seconds{target="192.168.0.1"} * 1000
cudy_ping_packet_loss_ratio{target="192.168.0.1"}

# Connected Wi-Fi clients by signal strength (dBm)
cudy_wifi_station_signal_dbm

# F50 5G NR signal quality & modem temperature (authenticated mode)
f50_nr5g_rsrp_dbm
f50_nr5g_sinr_db
f50_temperature_celsius
```
