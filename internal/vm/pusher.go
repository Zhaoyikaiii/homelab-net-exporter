package vm

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/golang/snappy"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/config"
)

const (
	FormatPrometheus  = "prometheus"
	FormatRemoteWrite = "remote_write"
	defaultPromPath   = "/api/v1/import/prometheus"
	defaultWritePath  = "/api/v1/write"
	maxErrBodyBytes   = 4096
)

// Pusher ships gathered Prometheus metric families to VictoriaMetrics or a Prometheus Remote Write receiver.
type Pusher struct {
	endpoint    string
	format      string
	extraLabels map[string]string
	bearerToken string
	username    string
	password    string
	httpClient  *http.Client
}

// NewPusher validates VMConfig and constructs a configured Pusher.
func NewPusher(cfg config.VMConfig) (*Pusher, error) {
	endpoint, format, err := ResolveEndpoint(cfg.URL, cfg.Format)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.InsecureSkipVerify {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	extra := make(map[string]string, len(cfg.ExtraLabels))
	for key, val := range cfg.ExtraLabels {
		trimmedKey := strings.TrimSpace(key)
		if trimmedKey != "" {
			extra[trimmedKey] = val
		}
	}
	return &Pusher{
		endpoint:    endpoint,
		format:      format,
		extraLabels: extra,
		bearerToken: cfg.BearerToken,
		username:    cfg.Username,
		password:    cfg.Password,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
	}, nil
}

// Endpoint returns the resolved HTTP destination URL.
func (pusher *Pusher) Endpoint() string {
	return pusher.endpoint
}

// Format returns the resolved wire format ("prometheus" or "remote_write").
func (pusher *Pusher) Format() string {
	return pusher.format
}

// ResolveEndpoint determines the target URL and wire format from user configuration.
func ResolveEndpoint(rawURL string, format string) (string, string, error) {
	trimmedURL := strings.TrimSpace(rawURL)
	if trimmedURL == "" {
		return "", "", fmt.Errorf("vm url is empty")
	}
	parsed, err := url.Parse(trimmedURL)
	if err != nil {
		return "", "", fmt.Errorf("parse vm url %q: %w", trimmedURL, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", "", fmt.Errorf("invalid vm url %q: scheme and host are required", trimmedURL)
	}

	lowerPath := strings.ToLower(parsed.Path)
	resolvedFormat := strings.ToLower(strings.TrimSpace(format))
	switch resolvedFormat {
	case "", "auto":
		if strings.HasSuffix(lowerPath, "/write") || strings.Contains(lowerPath, "remote_write") {
			resolvedFormat = FormatRemoteWrite
		} else {
			resolvedFormat = FormatPrometheus
		}
	case FormatPrometheus, FormatRemoteWrite:
	default:
		return "", "", fmt.Errorf("unsupported vm format %q", format)
	}

	if parsed.Path == "" || parsed.Path == "/" {
		if resolvedFormat == FormatRemoteWrite {
			parsed.Path = defaultWritePath
		} else {
			parsed.Path = defaultPromPath
		}
	}
	return parsed.String(), resolvedFormat, nil
}

// Push encodes families and sends them to VictoriaMetrics, returning the number of samples pushed.
func (pusher *Pusher) Push(ctx context.Context, families []*dto.MetricFamily, timestamp time.Time) (int, error) {
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	timestampMs := timestamp.UnixMilli()

	var body []byte
	var sampleCount int
	var contentType string
	var contentEncoding string
	var extraHeaders map[string]string
	var err error

	switch pusher.format {
	case FormatRemoteWrite:
		var protoBytes []byte
		protoBytes, sampleCount = EncodeRemoteWrite(families, pusher.extraLabels, timestampMs)
		if sampleCount == 0 {
			return 0, nil
		}
		body = snappy.Encode(nil, protoBytes)
		contentType = "application/x-protobuf"
		contentEncoding = "snappy"
		extraHeaders = map[string]string{"X-Prometheus-Remote-Write-Version": "0.1.0"}
	case FormatPrometheus:
		body, sampleCount, err = encodePrometheusGzip(families, pusher.extraLabels, timestampMs)
		if err != nil {
			return 0, err
		}
		if sampleCount == 0 {
			return 0, nil
		}
		contentType = string(expfmt.NewFormat(expfmt.TypeTextPlain))
		contentEncoding = "gzip"
	default:
		return 0, fmt.Errorf("unsupported vm format %q", pusher.format)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pusher.endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("build vm push request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	if contentEncoding != "" {
		req.Header.Set("Content-Encoding", contentEncoding)
	}
	for headerName, headerVal := range extraHeaders {
		req.Header.Set(headerName, headerVal)
	}
	if pusher.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+pusher.bearerToken)
	} else if pusher.username != "" || pusher.password != "" {
		req.SetBasicAuth(pusher.username, pusher.password)
	}

	resp, err := pusher.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("vm push failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBodyBytes))
		return 0, fmt.Errorf("vm push rejected with status %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return sampleCount, nil
}

func encodePrometheusGzip(families []*dto.MetricFamily, extraLabels map[string]string, timestampMs int64) ([]byte, int, error) {
	var compressed bytes.Buffer
	gzipWriter := gzip.NewWriter(&compressed)
	encoder := expfmt.NewEncoder(gzipWriter, expfmt.NewFormat(expfmt.TypeTextPlain))

	sampleCount := 0
	for _, family := range families {
		if family == nil || len(family.Metric) == 0 {
			continue
		}
		cloned := proto.Clone(family).(*dto.MetricFamily)
		for _, metric := range cloned.Metric {
			if metric.TimestampMs == nil {
				ts := timestampMs
				metric.TimestampMs = &ts
			}
			appendExtraLabelPairs(metric, extraLabels)
			sampleCount += countMetricSamples(cloned.GetType(), metric)
		}
		if err := encoder.Encode(cloned); err != nil {
			_ = gzipWriter.Close()
			return nil, 0, fmt.Errorf("encode prometheus family %s: %w", cloned.GetName(), err)
		}
	}
	if err := gzipWriter.Close(); err != nil {
		return nil, 0, fmt.Errorf("finalize gzip payload: %w", err)
	}
	return compressed.Bytes(), sampleCount, nil
}

func appendExtraLabelPairs(metric *dto.Metric, extraLabels map[string]string) {
	if len(extraLabels) == 0 {
		return
	}
	existing := make(map[string]struct{}, len(metric.Label))
	for _, pair := range metric.Label {
		existing[pair.GetName()] = struct{}{}
	}
	keys := make([]string, 0, len(extraLabels))
	for key := range extraLabels {
		if _, exists := existing[key]; !exists {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		name := key
		val := extraLabels[key]
		metric.Label = append(metric.Label, &dto.LabelPair{Name: &name, Value: &val})
	}
	sort.Slice(metric.Label, func(left int, right int) bool {
		return metric.Label[left].GetName() < metric.Label[right].GetName()
	})
}

func countMetricSamples(metricType dto.MetricType, metric *dto.Metric) int {
	switch metricType {
	case dto.MetricType_SUMMARY:
		return len(metric.GetSummary().GetQuantile()) + 2
	case dto.MetricType_HISTOGRAM:
		return len(metric.GetHistogram().GetBucket()) + 3
	default:
		return 1
	}
}

type rwLabel struct {
	name  string
	value string
}

// EncodeRemoteWrite marshals Prometheus MetricFamily entries into a Prometheus Remote Write 1.0 WriteRequest protobuf.
func EncodeRemoteWrite(families []*dto.MetricFamily, extraLabels map[string]string, defaultTimestampMs int64) ([]byte, int) {
	var out []byte
	sampleCount := 0

	appendSeries := func(name string, baseLabels []*dto.LabelPair, overrideName string, overrideVal string, value float64, tsMs int64) {
		labelMap := make(map[string]string, len(baseLabels)+len(extraLabels)+2)
		for key, val := range extraLabels {
			labelMap[key] = val
		}
		for _, pair := range baseLabels {
			labelMap[pair.GetName()] = pair.GetValue()
		}
		if overrideName != "" {
			labelMap[overrideName] = overrideVal
		}
		labelMap["__name__"] = name

		sorted := make([]rwLabel, 0, len(labelMap))
		for key, val := range labelMap {
			sorted = append(sorted, rwLabel{name: key, value: val})
		}
		sort.Slice(sorted, func(left int, right int) bool {
			return sorted[left].name < sorted[right].name
		})

		seriesBytes := marshalTimeSeries(sorted, value, tsMs)
		out = protowire.AppendTag(out, 1, protowire.BytesType)
		out = protowire.AppendBytes(out, seriesBytes)
		sampleCount++
	}

	for _, family := range families {
		if family == nil || len(family.Metric) == 0 {
			continue
		}
		metricName := family.GetName()
		metricType := family.GetType()
		for _, metric := range family.Metric {
			tsMs := defaultTimestampMs
			if metric.TimestampMs != nil {
				tsMs = metric.GetTimestampMs()
			}
			switch metricType {
			case dto.MetricType_COUNTER:
				if metric.Counter != nil {
					appendSeries(metricName, metric.Label, "", "", metric.Counter.GetValue(), tsMs)
				}
			case dto.MetricType_GAUGE:
				if metric.Gauge != nil {
					appendSeries(metricName, metric.Label, "", "", metric.Gauge.GetValue(), tsMs)
				}
			case dto.MetricType_UNTYPED:
				if metric.Untyped != nil {
					appendSeries(metricName, metric.Label, "", "", metric.Untyped.GetValue(), tsMs)
				}
			case dto.MetricType_SUMMARY:
				if summary := metric.Summary; summary != nil {
					for _, quantile := range summary.Quantile {
						appendSeries(metricName, metric.Label, "quantile", strconv.FormatFloat(quantile.GetQuantile(), 'g', -1, 64), quantile.GetValue(), tsMs)
					}
					appendSeries(metricName+"_sum", metric.Label, "", "", summary.GetSampleSum(), tsMs)
					appendSeries(metricName+"_count", metric.Label, "", "", float64(summary.GetSampleCount()), tsMs)
				}
			case dto.MetricType_HISTOGRAM:
				if hist := metric.Histogram; hist != nil {
					for _, bucket := range hist.Bucket {
						appendSeries(metricName+"_bucket", metric.Label, "le", strconv.FormatFloat(bucket.GetUpperBound(), 'g', -1, 64), float64(bucket.GetCumulativeCount()), tsMs)
					}
					appendSeries(metricName+"_bucket", metric.Label, "le", "+Inf", float64(hist.GetSampleCount()), tsMs)
					appendSeries(metricName+"_sum", metric.Label, "", "", hist.GetSampleSum(), tsMs)
					appendSeries(metricName+"_count", metric.Label, "", "", float64(hist.GetSampleCount()), tsMs)
				}
			}
		}
	}
	return out, sampleCount
}

func marshalTimeSeries(labels []rwLabel, value float64, timestampMs int64) []byte {
	var series []byte
	for _, label := range labels {
		var labelBytes []byte
		labelBytes = protowire.AppendTag(labelBytes, 1, protowire.BytesType)
		labelBytes = protowire.AppendString(labelBytes, label.name)
		labelBytes = protowire.AppendTag(labelBytes, 2, protowire.BytesType)
		labelBytes = protowire.AppendString(labelBytes, label.value)

		series = protowire.AppendTag(series, 1, protowire.BytesType)
		series = protowire.AppendBytes(series, labelBytes)
	}
	var sampleBytes []byte
	sampleBytes = protowire.AppendTag(sampleBytes, 1, protowire.Fixed64Type)
	sampleBytes = protowire.AppendFixed64(sampleBytes, math.Float64bits(value))
	sampleBytes = protowire.AppendTag(sampleBytes, 2, protowire.VarintType)
	sampleBytes = protowire.AppendVarint(sampleBytes, uint64(timestampMs))

	series = protowire.AppendTag(series, 2, protowire.BytesType)
	series = protowire.AppendBytes(series, sampleBytes)
	return series
}
