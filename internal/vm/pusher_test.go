package vm

import (
	"compress/gzip"
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang/snappy"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/config"
)

func TestResolveEndpoint(tst *testing.T) {
	endpoint, format, err := ResolveEndpoint("http://127.0.0.1:8428", "auto")
	if err != nil {
		tst.Fatalf("ResolveEndpoint failed: %v", err)
	}
	if endpoint != "http://127.0.0.1:8428/api/v1/import/prometheus" || format != FormatPrometheus {
		tst.Fatalf("unexpected auto resolution: %s %s", endpoint, format)
	}

	endpoint, format, err = ResolveEndpoint("http://127.0.0.1:8428/api/v1/write", "auto")
	if err != nil {
		tst.Fatalf("ResolveEndpoint write failed: %v", err)
	}
	if endpoint != "http://127.0.0.1:8428/api/v1/write" || format != FormatRemoteWrite {
		tst.Fatalf("unexpected auto write resolution: %s %s", endpoint, format)
	}

	endpoint, format, err = ResolveEndpoint("http://127.0.0.1:8428", "remote_write")
	if err != nil {
		tst.Fatalf("ResolveEndpoint explicit remote_write failed: %v", err)
	}
	if endpoint != "http://127.0.0.1:8428/api/v1/write" || format != FormatRemoteWrite {
		tst.Fatalf("unexpected explicit remote_write resolution: %s %s", endpoint, format)
	}
}

func TestPushPrometheusTextImport(tst *testing.T) {
	var receivedPath string
	var receivedAuth string
	var receivedBody string

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		receivedPath = req.URL.Path
		receivedAuth = req.Header.Get("Authorization")
		if req.Header.Get("Content-Encoding") != "gzip" {
			tst.Fatalf("expected gzip encoding, got %q", req.Header.Get("Content-Encoding"))
		}
		gz, err := gzip.NewReader(req.Body)
		if err != nil {
			tst.Fatal(err)
		}
		defer gz.Close()
		bodyBytes, err := io.ReadAll(gz)
		if err != nil {
			tst.Fatal(err)
		}
		receivedBody = string(bodyBytes)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	registry := prometheus.NewRegistry()
	gauge := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "cudy_load1", Help: "Load 1m"}, []string{"router"})
	gauge.WithLabelValues("tr3000").Set(0.75)
	registry.MustRegister(gauge)

	families, err := registry.Gather()
	if err != nil {
		tst.Fatal(err)
	}
	pusher, err := NewPusher(config.VMConfig{
		URL:         server.URL,
		Format:      "prometheus",
		BearerToken: "tok-123",
		ExtraLabels: map[string]string{"site": "home", "router": "ignored-override"},
	})
	if err != nil {
		tst.Fatal(err)
	}
	samples, err := pusher.Push(context.Background(), families, time.Unix(1700000000, 0))
	if err != nil {
		tst.Fatalf("Push failed: %v", err)
	}
	if samples != 1 {
		tst.Fatalf("expected 1 sample, got %d", samples)
	}
	if receivedPath != defaultPromPath || receivedAuth != "Bearer tok-123" {
		tst.Fatalf("unexpected path/auth: %q / %q", receivedPath, receivedAuth)
	}
	if !strings.Contains(receivedBody, `cudy_load1{router="tr3000",site="home"} 0.75 1700000000000`) {
		tst.Fatalf("unexpected exposition body:\n%s", receivedBody)
	}
}

func TestPushRemoteWriteSnappyProtobuf(tst *testing.T) {
	var decodedProto []byte
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		if req.URL.Path != defaultWritePath {
			tst.Fatalf("unexpected path: %s", req.URL.Path)
		}
		if req.Header.Get("Content-Encoding") != "snappy" {
			tst.Fatalf("expected snappy encoding, got %q", req.Header.Get("Content-Encoding"))
		}
		if req.Header.Get("X-Prometheus-Remote-Write-Version") != "0.1.0" {
			tst.Fatalf("missing remote write version header")
		}
		compressed, err := io.ReadAll(req.Body)
		if err != nil {
			tst.Fatal(err)
		}
		decodedProto, err = snappy.Decode(nil, compressed)
		if err != nil {
			tst.Fatalf("snappy decode failed: %v", err)
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	registry := prometheus.NewRegistry()
	gauge := prometheus.NewGauge(prometheus.GaugeOpts{Name: "f50_nr5g_rsrp_dbm", Help: "5G RSRP"})
	gauge.Set(-84.5)
	registry.MustRegister(gauge)

	families, err := registry.Gather()
	if err != nil {
		tst.Fatal(err)
	}
	pusher, err := NewPusher(config.VMConfig{
		URL:         server.URL,
		Format:      "remote_write",
		ExtraLabels: map[string]string{"env": "homelab"},
	})
	if err != nil {
		tst.Fatal(err)
	}
	samples, err := pusher.Push(context.Background(), families, time.Unix(1700000000, 0))
	if err != nil {
		tst.Fatalf("remote write push failed: %v", err)
	}
	if samples != 1 {
		tst.Fatalf("expected 1 sample, got %d", samples)
	}
	labels, value, tsMs := decodeFirstTimeSeries(tst, decodedProto)
	if labels["__name__"] != "f50_nr5g_rsrp_dbm" || labels["env"] != "homelab" {
		tst.Fatalf("unexpected decoded labels: %+v", labels)
	}
	if math.Abs(value-(-84.5)) > 1e-9 || tsMs != 1700000000000 {
		tst.Fatalf("unexpected sample value/ts: %v / %d", value, tsMs)
	}
}

func decodeFirstTimeSeries(tst *testing.T, wire []byte) (map[string]string, float64, int64) {
	tst.Helper()
	fieldNum, wireType, consumed := protowire.ConsumeTag(wire)
	if consumed < 0 || fieldNum != 1 || wireType != protowire.BytesType {
		tst.Fatalf("unexpected WriteRequest tag: field=%d wire=%d", fieldNum, wireType)
	}
	seriesBytes, consumedLen := protowire.ConsumeBytes(wire[consumed:])
	if consumedLen < 0 {
		tst.Fatal("failed to consume TimeSeries bytes")
	}
	labels := make(map[string]string)
	var sampleVal float64
	var sampleTS int64
	rest := seriesBytes
	for len(rest) > 0 {
		num, wType, tagLen := protowire.ConsumeTag(rest)
		if tagLen < 0 {
			tst.Fatal("invalid TimeSeries tag")
		}
		rest = rest[tagLen:]
		sub, subLen := protowire.ConsumeBytes(rest)
		if subLen < 0 || wType != protowire.BytesType {
			tst.Fatal("invalid TimeSeries field")
		}
		rest = rest[subLen:]
		switch num {
		case 1:
			var name, val string
			for len(sub) > 0 {
				lNum, _, lTagLen := protowire.ConsumeTag(sub)
				sub = sub[lTagLen:]
				strVal, strLen := protowire.ConsumeString(sub)
				sub = sub[strLen:]
				if lNum == 1 {
					name = strVal
				} else if lNum == 2 {
					val = strVal
				}
			}
			labels[name] = val
		case 2:
			for len(sub) > 0 {
				sNum, _, sTagLen := protowire.ConsumeTag(sub)
				sub = sub[sTagLen:]
				if sNum == 1 {
					bits, fLen := protowire.ConsumeFixed64(sub)
					sampleVal = math.Float64frombits(bits)
					sub = sub[fLen:]
				} else if sNum == 2 {
					rawTS, vLen := protowire.ConsumeVarint(sub)
					sampleTS = int64(rawTS)
					sub = sub[vLen:]
				}
			}
		}
	}
	return labels, sampleVal, sampleTS
}
