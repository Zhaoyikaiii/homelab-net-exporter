package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/common/expfmt"

	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/config"
	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/cudy"
	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/f50"
	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/metrics"
	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/vm"
)

func main() {
	configPath := flag.String("config", "", "Path to optional YAML config file")
	once := flag.Bool("once", false, "Run one collection (and optional VM push) cycle and exit")
	dumpMetrics := flag.Bool("dump-metrics", false, "Write gathered Prometheus metrics to stdout when running with -once")
	flag.Parse()

	logger := log.New(os.Stderr, "beat ", log.LstdFlags)

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Fatalf("load config: %v", err)
	}

	var cudyClient *cudy.Client
	if cfg.Cudy.Enabled {
		cudyClient, err = cudy.NewClient(cfg.Cudy, cfg.ScrapeTimeout)
		if err != nil {
			logger.Fatalf("init cudy client: %v", err)
		}
		defer func() {
			_ = cudyClient.Close()
		}()
	}

	var f50Client *f50.Client
	if cfg.F50.Enabled {
		f50Client, err = f50.NewClient(cfg.F50, cfg.ScrapeTimeout)
		if err != nil {
			logger.Fatalf("init f50 client: %v", err)
		}
	}

	var vmPusher *vm.Pusher
	if strings.TrimSpace(cfg.VM.URL) != "" {
		vmPusher, err = vm.NewPusher(cfg.VM)
		if err != nil {
			logger.Fatalf("init vm pusher: %v", err)
		}
		logger.Printf("VictoriaMetrics push enabled: endpoint=%s format=%s", vmPusher.Endpoint(), vmPusher.Format())
	}

	collector := metrics.NewCollector(vmPusher != nil)
	registry := prometheus.NewRegistry()
	if err := registry.Register(collector); err != nil {
		logger.Fatalf("register collector: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	runCycle := func(parentCtx context.Context) bool {
		cycleCtx, cycleCancel := context.WithTimeout(parentCtx, cfg.ScrapeTimeout)
		defer cycleCancel()

		var wg sync.WaitGroup
		var cudyErr error
		var f50Err error

		if cudyClient != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				started := time.Now()
				snap, err := cudyClient.Collect(cycleCtx)
				duration := time.Since(started)
				collector.UpdateCudy(snap, duration, err)
				if err != nil {
					cudyErr = err
					logger.Printf("cudy scrape failed (%s): %v", duration.Round(time.Millisecond), err)
					return
				}
				logger.Printf("cudy scrape ok (%s): ifaces=%d devs=%d radios=%d stations=%d pings=%d",
					duration.Round(time.Millisecond),
					len(snap.Interfaces),
					len(snap.Devices),
					len(snap.Radios),
					len(snap.Stations),
					len(snap.Pings),
				)
			}()
		}

		if f50Client != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				started := time.Now()
				snap, err := f50Client.Collect(cycleCtx)
				duration := time.Since(started)
				collector.UpdateF50(snap, duration, err)
				if err != nil {
					f50Err = err
					logger.Printf("f50 scrape warning/error (%s): %v", duration.Round(time.Millisecond), err)
					return
				}
				mode := "public"
				if snap.Authenticated {
					mode = "authenticated"
				}
				logger.Printf("f50 scrape ok (%s): mode=%s model=%s provider=%s network=%s",
					duration.Round(time.Millisecond),
					mode,
					snap.Device.ModelName,
					snap.Device.NetworkProvider,
					snap.Cellular.NetworkType,
				)
			}()
		}

		wg.Wait()

		var vmErr error
		if vmPusher != nil {
			families, gatherErr := registry.Gather()
			if gatherErr != nil {
				vmErr = gatherErr
				logger.Printf("gather metrics for vm push failed: %v", gatherErr)
			} else {
				pushTimeout := cfg.VM.Timeout
				if pushTimeout <= 0 {
					pushTimeout = 5 * time.Second
				}
				pushCtx, pushCancel := context.WithTimeout(parentCtx, pushTimeout)
				started := time.Now()
				samples, err := vmPusher.Push(pushCtx, families, started)
				pushCancel()
				duration := time.Since(started)
				collector.UpdateVMPush(samples, duration, err)
				if err != nil {
					vmErr = err
					logger.Printf("vm push failed (%s): %v", duration.Round(time.Millisecond), err)
				} else {
					logger.Printf("vm push ok (%s): samples=%d", duration.Round(time.Millisecond), samples)
				}
			}
		}

		return cudyErr == nil && f50Err == nil && vmErr == nil
	}

	if *once {
		ok := runCycle(ctx)
		if *dumpMetrics {
			families, err := registry.Gather()
			if err != nil {
				logger.Fatalf("gather metrics: %v", err)
			}
			encoder := expfmt.NewEncoder(os.Stdout, expfmt.NewFormat(expfmt.TypeTextPlain))
			for _, family := range families {
				if err := encoder.Encode(family); err != nil {
					logger.Fatalf("encode metric %s: %v", family.GetName(), err)
				}
			}
		}
		if !ok {
			os.Exit(1)
		}
		return
	}

	runCycle(ctx)

	metricsPath := cfg.MetricsPath
	if !strings.HasPrefix(metricsPath, "/") {
		metricsPath = "/" + metricsPath
	}
	mux := http.NewServeMux()
	mux.Handle(metricsPath, promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(writer http.ResponseWriter, req *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"status":       "ok",
			"cudy_enabled": cfg.Cudy.Enabled,
			"f50_enabled":  cfg.F50.Enabled,
			"vm_enabled":   vmPusher != nil,
		})
	})
	mux.HandleFunc("/", func(writer http.ResponseWriter, req *http.Request) {
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(writer, "<html><body><h1>beat router exporter</h1><p><a href='%s'>Metrics</a> | <a href='/healthz'>Health</a></p></body></html>\n", metricsPath)
	})

	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	serverErrCh := make(chan error, 1)
	go func() {
		logger.Printf("listening on %s (metrics=%s interval=%s)", cfg.ListenAddr, metricsPath, cfg.Interval)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErrCh <- err
		}
		close(serverErrCh)
	}()

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Printf("shutting down...")
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutdownCancel()
			if err := server.Shutdown(shutdownCtx); err != nil {
				logger.Printf("http shutdown error: %v", err)
			}
			return
		case err := <-serverErrCh:
			if err != nil {
				logger.Fatalf("http server error: %v", err)
			}
			return
		case <-ticker.C:
			runCycle(ctx)
		}
	}
}
