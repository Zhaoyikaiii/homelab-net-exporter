package cudy

import (
	"math"
	"os/exec"
	"slices"
	"strings"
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

func TestParseUSBDevices(tst *testing.T) {
	raw := "===USB===\n" +
		"4-3.1\t19d2\t1353\t5000\tF50\t17\n" +
		"3-2\t0000\t0001\t12\t\t8\n" +
		"3-4\t0000\t0002\t12\tLegacy device\n" +
		"3-5\t0000\t0003\t480\n" +
		"3-6\t0000\t0004\t12\tUnknown\tbad\n"
	snap, err := ParseProbeOutput(raw, time.Time{})
	if err != nil {
		tst.Fatal(err)
	}
	want := []USBDevice{
		{BusID: "4-3.1", VendorID: "19d2", ProductID: "1353", SpeedMbps: 5000, Product: "F50", DevNum: 17, HasDevNum: true},
		{BusID: "3-2", VendorID: "0000", ProductID: "0001", SpeedMbps: 12, DevNum: 8, HasDevNum: true},
		{BusID: "3-4", VendorID: "0000", ProductID: "0002", SpeedMbps: 12, Product: "Legacy device"},
		{BusID: "3-5", VendorID: "0000", ProductID: "0003", SpeedMbps: 480},
		{BusID: "3-6", VendorID: "0000", ProductID: "0004", SpeedMbps: 12, Product: "Unknown"},
	}
	if !slices.Equal(snap.USBDevices, want) {
		tst.Errorf("USB devices = %+v, want %+v", snap.USBDevices, want)
	}
}

const usbRebootLog = `Mon Jan  1 00:02:00 2024 kern.info kernel: [  120.001] usb 4-3.1: USB disconnect, device number 7
Mon Jan  1 00:02:00 2024 kern.info kernel: [  120.002] cdc_ether 4-3.1:1.0 eth5: unregister 'cdc_ether' usb-test-3.1, CDC Ethernet Device
Mon Jan  1 00:02:04 2024 kern.info kernel: [  124.125] usb 3-3.1: new full-speed USB device number 5 using xhci-hcd
Mon Jan  1 00:02:07 2024 kern.info kernel: [  127.123] usb 3-3.1: USB disconnect, device number 5
Mon Jan  1 00:02:15 2024 kern.info kernel: [  135.250] usb 4-3.1: new SuperSpeed USB device number 8 using xhci-hcd
Mon Jan  1 00:02:21 2024 kern.info kernel: [  141.375] usb 4-3.1: USB disconnect, device number 8
Mon Jan  1 00:02:29 2024 kern.info kernel: [  149.500] usb 4-3.1: new SuperSpeed USB device number 9 using xhci-hcd
Mon Jan  1 00:02:30 2024 kern.info kernel: [  150.001] cdc_ether 4-3.1:1.0 eth5: register 'cdc_ether' at usb-test-3.1, CDC Ethernet Device
Mon Jan  1 00:02:32 2024 kern.warn kernel: [  152.000] usb usb4-port3: over-current condition
Mon Jan  1 00:02:33 2024 kern.err kernel: [  153.000] Under-voltage detected!`

const usbNoiseLog = `Mon Jan  1 00:02:34 2024 daemon.info app: [154.1] usb 4-3.1: USB disconnect
Mon Jan  1 00:02:34 2024 kern.info kernel: [154.2] usb 3-3.1: new low-speed USB device number 6 using xhci-hcd
Mon Jan  1 00:02:34 2024 kern.info kernel: [154.3] usbcore: registered new interface driver cdc_ether
Mon Jan  1 00:02:34 2024 kern.info kernel: [154.4] cdc_ether 4-3.1:1.0 eth5: kevent 12 may have been dropped
Mon Jan  1 00:02:34 2024 kern.info kernel: [invalid] usb 4-3.1: USB disconnect`

func TestParseUSBLog(tst *testing.T) {
	snap, err := ParseProbeOutput("===USBLOG===\n"+usbRebootLog+"\n"+usbNoiseLog, time.Time{})
	if err != nil {
		tst.Fatal(err)
	}
	want := []USBLogEvent{
		{120.001, "disconnect", "4-3.1"}, {120.002, "cdc_ether_unregister", "4-3.1"},
		{124.125, "fullspeed_boot", "3-3.1"}, {127.123, "disconnect", "3-3.1"},
		{135.250, "superspeed_enum", "4-3.1"}, {141.375, "disconnect", "4-3.1"},
		{149.500, "superspeed_enum", "4-3.1"}, {150.001, "cdc_ether_register", "4-3.1"},
		{152, "over_current", "usb4-port3"}, {153, "under_voltage", ""},
	}
	if !slices.Equal(snap.USBLogEvents, want) {
		tst.Fatalf("USB log events = %+v, want %+v", snap.USBLogEvents, want)
	}
	var reboots []float64
	for i, event := range snap.USBLogEvents {
		if boot, matched := MatchUSBReboot(snap.USBLogEvents[:i], event); matched {
			if boot != want[2] {
				tst.Errorf("matched boot stage %+v, want %+v", boot, want[2])
			}
			reboots = append(reboots, event.KernelUptimeSec)
		}
	}
	if !slices.Equal(reboots, []float64{150.001}) {
		tst.Errorf("fingerprints completed at %v, want [150.001]", reboots)
	}
}

func TestUSBRebootFingerprint(tst *testing.T) {
	disconnect := USBLogEvent{10, USBDisconnect, "8-2"}
	boot := USBLogEvent{14, USBFullSpeedBoot, "7-2"}
	super := USBLogEvent{20, USBSuperSpeedEnum, "8-2"}
	register := USBLogEvent{40, USBCDCRegister, "8-2"}
	for _, tc := range []struct {
		name    string
		history []USBLogEvent
		end     USBLogEvent
		want    bool
	}{
		{"within window", []USBLogEvent{disconnect, boot, super}, USBLogEvent{70, USBCDCRegister, "8-2"}, true},
		{"too late", []USBLogEvent{disconnect, boot, super}, USBLogEvent{70.001, USBCDCRegister, "8-2"}, false},
		{"missing disconnect", []USBLogEvent{boot, super}, register, false},
		{"ordinary reconnect", []USBLogEvent{disconnect, super}, register, false},
		{"missing superspeed", []USBLogEvent{disconnect, boot}, register, false},
		{"boot on another port", []USBLogEvent{disconnect, {14, USBFullSpeedBoot, "7-3"}, super}, register, false},
		{"same bus as boot", []USBLogEvent{disconnect, {14, USBFullSpeedBoot, "8-2"}, super}, register, false},
		{"superspeed on another bus", []USBLogEvent{disconnect, boot, {20, USBSuperSpeedEnum, "9-2"}}, register, false},
		{"boot after superspeed", []USBLogEvent{disconnect, super, {25, USBFullSpeedBoot, "7-2"}}, register, false},
		{"inverted kernel timestamps", []USBLogEvent{disconnect, {25, USBFullSpeedBoot, "7-2"}, super}, register, false},
		{"register on another bus", []USBLogEvent{disconnect, boot, super}, USBLogEvent{40, USBCDCRegister, "9-2"}, false},
		{"repeat registration", []USBLogEvent{disconnect, boot, super, register, {41, USBSuperSpeedEnum, "8-2"}}, USBLogEvent{42, USBCDCRegister, "8-2"}, false},
		{"second boot on same port", []USBLogEvent{disconnect, boot, super, register, {41, USBDisconnect, "8-2"}, {45, USBFullSpeedBoot, "7-2"}, {50, USBSuperSpeedEnum, "8-2"}}, USBLogEvent{60, USBCDCRegister, "8-2"}, true},
		{"usb2 high-speed reboot", []USBLogEvent{{10, USBDisconnect, "7-2"}, {14, USBFullSpeedBoot, "7-2"}, {22, USBHighSpeedEnum, "7-2"}}, USBLogEvent{35, USBCDCRegister, "7-2"}, true},
		{"usb3 to usb2 cable swap reboot", []USBLogEvent{disconnect, {14, USBFullSpeedBoot, "7-2"}, {22, USBHighSpeedEnum, "7-2"}}, USBLogEvent{35, USBCDCRegister, "7-2"}, true},
		{"usb2 ordinary reconnect", []USBLogEvent{{10, USBDisconnect, "7-2"}, {22, USBHighSpeedEnum, "7-2"}}, USBLogEvent{35, USBCDCRegister, "7-2"}, false},
		{"usb2 boot on different bus", []USBLogEvent{{10, USBDisconnect, "7-2"}, {14, USBFullSpeedBoot, "8-2"}, {22, USBHighSpeedEnum, "7-2"}}, USBLogEvent{35, USBCDCRegister, "7-2"}, false},
	} {
		tst.Run(tc.name, func(tst *testing.T) {
			if _, matched := MatchUSBReboot(tc.history, tc.end); matched != tc.want {
				tst.Errorf("matched = %t, want %t", matched, tc.want)
			}
		})
	}
}

func TestUSBLogProbeFilter(tst *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		tst.Skip("POSIX shell unavailable")
	}
	command := BuildProbeCommand(nil, nil, 0)
	if _, err := exec.Command(sh, "-n", "-c", command).CombinedOutput(); err != nil {
		tst.Fatalf("invalid shell probe: %v", err)
	}
	_, section, ok := strings.Cut(command, "echo '===USBLOG==='; ")
	if !ok {
		tst.Fatal("missing USBLOG section")
	}
	pipeline, _, _ := strings.Cut(section, "; ")
	cmd := exec.Command(sh, "-c", "logread() { cat; }; "+pipeline)
	old := "kern.info kernel: [1.0] usb 9-2: USB disconnect\n"
	cmd.Stdin = strings.NewReader(strings.Repeat(old, USBLogLimit) + usbRebootLog + "\n" + strings.Repeat(usbNoiseLog+"\n", USBLogLimit))
	got, err := cmd.CombinedOutput()
	if err != nil {
		tst.Fatal(err)
	}
	want := strings.Repeat(old, USBLogLimit-len(strings.Split(usbRebootLog, "\n"))) + usbRebootLog + "\n"
	if string(got) != want {
		tst.Fatalf("expected the last %d matching kernel messages, got %d lines", USBLogLimit, strings.Count(string(got), "\n"))
	}
}
