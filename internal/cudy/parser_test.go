package cudy

import (
	"math"
	"testing"
	"time"
)

func TestParseProbeOutput(tst *testing.T) {
	raw := `===BOARD===
{"kernel":"6.12.94","hostname":"OpenWrt","model":"Cudy TR3000 256MB v1","board_name":"cudy,tr3000-256mb-v1","release":{"version":"25.12.5","revision":"r33051-f5dae5ece4","target":"mediatek/filogic"}}
===SYSINFO===
{"uptime":1000,"load":[65536,32768,16384],"memory":{"total":500000,"free":300000,"shared":1000,"buffered":2000,"available":350000,"cached":40000},"root":{"total":100,"free":80,"used":20,"avail":75},"tmp":{"total":50,"free":40,"used":10,"avail":40}}
===PROCSTAT===
cpu  1000 0 2000 10000 50 100 200 0 0 0
cpu0 500 0 1000 5000 25 50 100 0 0 0
===THERMAL===
thermal_zone0	cpu-thermal	44345
===CONNTRACK===
128	16384
===USB===
2-1	19d2	1353	5000	F50
===IFACES===
{"interface":[{"interface":"f50","up":true,"available":true,"uptime":1200,"l3_device":"eth2","proto":"dhcp","metric":10,"ipv4-address":[{"address":"192.168.0.10"}],"route":[{"target":"0.0.0.0","nexthop":"192.168.0.1"}]}]}
===DEVICES===
{"eth2":{"type":"Network device","up":true,"carrier":true,"mtu":1500,"speed":"851H","macaddr":"02:00:00:00:00:02","statistics":{"rx_bytes":12345,"tx_bytes":6789,"rx_packets":100,"tx_packets":50,"rx_errors":0,"tx_errors":0,"rx_dropped":0,"tx_dropped":1,"collisions":0,"multicast":0}}}
===WIFI_INFO===
IFACE:phy1-ap0
phy1-ap0 ESSID: "HomeLab-5G"
         Access Point: 02:00:00:00:00:10
         Mode: Master  Channel: 36 (5.180 GHz)  HT Mode: HE80
         Tx-Power: 20 dBm  Link Quality: 70/70
         Signal: -35 dBm  Noise: -92 dBm
         Bit Rate: 1200.9 MBit/s
         Type: nl80211  HW Mode(s): 802.11ax/ac/n
CLIENTS:phy1-ap0
{"freq":5180,"clients":{"02:00:00:00:00:20":{"assoc":true,"authorized":true,"signal":-23,"bytes":{"rx":1000,"tx":2000},"packets":{"rx":10,"tx":20},"airtime":{"rx":500000,"tx":1500000},"rate":{"rx":30620000,"tx":120090000}}}}
===DHCP===
1796693425 02:00:00:00:00:20 192.168.1.100 Workstation 01:02:00:00:00:00:20
===ARP===
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.100    0x1         0x2         02:00:00:00:00:20     *        br-lan
===SERVICES===
SVC:acc
{"acc":{"instances":{"instance1":{"running":true}}}}
===PING===
TARGET:192.168.0.1
PING 192.168.0.1 (192.168.0.1): 56 data bytes
2 packets transmitted, 2 packets received, 0% packet loss
round-trip min/avg/max = 0.306/0.335/0.365 ms
`
	snapshot, err := ParseProbeOutput(raw, time.Unix(1700000000, 0))
	if err != nil {
		tst.Fatalf("ParseProbeOutput failed: %v", err)
	}
	if snapshot.Board.Model != "Cudy TR3000 256MB v1" {
		tst.Fatalf("unexpected board model: %q", snapshot.Board.Model)
	}
	if math.Abs(snapshot.System.Load1-1.0) > 1e-6 || math.Abs(snapshot.System.Load5-0.5) > 1e-6 {
		tst.Fatalf("unexpected loads: %+v", snapshot.System)
	}
	if snapshot.System.RootTotalBytes != 100*1024 {
		tst.Fatalf("unexpected root bytes: %v", snapshot.System.RootTotalBytes)
	}
	if len(snapshot.CPUStats) != 2 || snapshot.CPUStats[0].CPU != "all" || snapshot.CPUStats[0].UserSec != 10 {
		tst.Fatalf("unexpected cpu stats: %+v", snapshot.CPUStats)
	}
	if len(snapshot.Thermals) != 1 || math.Abs(snapshot.Thermals[0].TempCelsius-44.345) > 1e-6 {
		tst.Fatalf("unexpected thermals: %+v", snapshot.Thermals)
	}
	if snapshot.Conntrack.Count != 128 || snapshot.Conntrack.Max != 16384 {
		tst.Fatalf("unexpected conntrack: %+v", snapshot.Conntrack)
	}
	if len(snapshot.USBDevices) != 1 || snapshot.USBDevices[0].SpeedMbps != 5000 {
		tst.Fatalf("unexpected usb devices: %+v", snapshot.USBDevices)
	}
	if len(snapshot.Devices) != 1 || snapshot.Devices[0].SpeedMbps != 851 || snapshot.Devices[0].Duplex != "half" {
		tst.Fatalf("unexpected devices: %+v", snapshot.Devices)
	}
	if len(snapshot.Radios) != 1 || snapshot.Radios[0].Band != "5GHz" || snapshot.Radios[0].HWMode != "802.11ax/ac/n" || snapshot.Radios[0].ClientCount != 1 {
		tst.Fatalf("unexpected radios: %+v", snapshot.Radios)
	}
	if len(snapshot.Stations) != 1 || snapshot.Stations[0].Hostname != "Workstation" || snapshot.Stations[0].TxRateBps != 1200900000 {
		tst.Fatalf("unexpected stations: %+v", snapshot.Stations)
	}
	if len(snapshot.Services) != 1 || !snapshot.Services[0].Running {
		tst.Fatalf("unexpected services: %+v", snapshot.Services)
	}
	if len(snapshot.Pings) != 1 || math.Abs(snapshot.Pings[0].AvgRTTSeconds-0.000335) > 1e-9 {
		tst.Fatalf("unexpected pings: %+v", snapshot.Pings)
	}
}

func TestExtractHostKeyAlgorithms(tst *testing.T) {
	knownHosts := []byte("# comment\n192.168.1.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n")
	algs := extractHostKeyAlgorithms(knownHosts, "192.168.1.1", 22)
	if len(algs) != 1 || algs[0] != "ssh-ed25519" {
		tst.Fatalf("expected [ssh-ed25519], got %v", algs)
	}
}
