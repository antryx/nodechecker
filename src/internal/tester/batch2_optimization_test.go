package tester

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/proxyclient"
)

func TestComputeSpeedPipeCap(t *testing.T) {
	cases := []struct {
		name       string
		enabled    bool
		concurrent int
		speedConc  int
		wantCap    int
	}{
		{"default_12_4", true, 12, 4, 20},
		{"tight_speed_12_1", true, 12, 1, 16},
		{"wide_speed_12_12", true, 12, 12, 0},
		{"small_concurrent_4_2", true, 4, 2, 8},
		{"speed_disabled", false, 12, 4, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.SpeedTest.Enabled = tc.enabled
			cfg.Network.Concurrent = tc.concurrent
			cfg.Network.SpeedConcurrent = tc.speedConc
			if got := computeSpeedPipeCap(cfg); got != tc.wantCap {
				t.Fatalf("computeSpeedPipeCap() = %d, want %d", got, tc.wantCap)
			}
		})
	}

	def := config.DefaultConfig()
	r := NewRunner(def)
	if r.speedPipeSem == nil || cap(r.speedPipeSem) != 20 {
		t.Fatalf("default Runner speedPipeSem cap = %v, want 20", r.speedPipeSem)
	}
}

func TestMeasureDownloadSpeedReservesFallbackBudget(t *testing.T) {
	payload := bytes.Repeat([]byte("F"), 1024*1024)
	var fastHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow200" {
			// 立即返回 200 绕过 headerTimeout，随后滴水式阻塞以测试兜底预算预留。
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			if flusher != nil {
				flusher.Flush()
			}
			ticker := time.NewTicker(200 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-r.Context().Done():
					return
				case <-ticker.C:
					_, err := w.Write([]byte("x"))
					if err != nil {
						return
					}
					if flusher != nil {
						flusher.Flush()
					}
				}
			}
		}
		fastHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.SpeedTest.DownloadURL = srv.URL + "/slow200"
	cfg.SpeedTest.FallbackURLs = []string{srv.URL + "/fast"}
	cfg.SpeedTest.TimeoutSec = 6
	cfg.SpeedTest.DownloadMB = 1
	cfg.SpeedTest.Streams = 1

	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()

	start := time.Now()
	got := (&Runner{cfg: cfg}).measureDownloadSpeedDetailed(context.Background(), pc).mbps
	elapsed := time.Since(start)
	if got <= 0 || fastHits.Load() == 0 {
		t.Fatalf("expected fallback to succeed with speed > 0, got=%.2f fastHits=%d elapsed=%v", got, fastHits.Load(), elapsed)
	}
	if elapsed > 5500*time.Millisecond {
		t.Fatalf("slow200 primary consumed fallback budget: elapsed %v", elapsed)
	}
}
