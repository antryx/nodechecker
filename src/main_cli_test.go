package main

import (
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestApplyCLIOverrides(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Inputs.LocalFiles = []string{"from-config.yaml"}
	cfg.Inputs.Subscriptions = []string{"https://config.example/sub"}
	cfg.Output.CSVFile = "config.csv"
	cfg.Network.Concurrent = 6
	cfg.SpeedTest.Enabled = true
	cfg.Unlock.Enabled = false
	cfg.Unlock.Platforms = []string{"claude", "chatgpt_web"}
	cfg.Advanced.Retry.Enabled = true

	commaPath := filepath.Join(t.TempDir(), "local,nodes.yaml")
	if err := os.WriteFile(commaPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	applyCLIOverrides(cfg, cliOverrides{
		files:       []string{"extra-a.yaml, extra-b.yaml", commaPath},
		subs:        []string{" https://cli.example/one, ,https://cli.example/two ", "https://cli.example/three?token=a,b"},
		output:      "cli.csv",
		concurrent:  24,
		nodeTimeout: -1,
		noSpeed:     true,
		noUnlock:    true,
		noPreflight: true,
		noRetry:     true,
		diagnostics: true,
		debug:       true,
		noProgress:  true,
		noColor:     true,
	})

	if want := []string{"from-config.yaml", "extra-a.yaml", "extra-b.yaml", commaPath}; !reflect.DeepEqual(cfg.Inputs.LocalFiles, want) {
		t.Errorf("local files = %#v, want %#v", cfg.Inputs.LocalFiles, want)
	}
	if want := []string{"https://config.example/sub", "https://cli.example/one", "https://cli.example/two", "https://cli.example/three?token=a,b"}; !reflect.DeepEqual(cfg.Inputs.Subscriptions, want) {
		t.Errorf("subscriptions = %#v, want %#v", cfg.Inputs.Subscriptions, want)
	}
	if cfg.Output.CSVFile != "cli.csv" || cfg.Network.Concurrent != 24 {
		t.Errorf("scalar overrides not applied: output=%q concurrent=%d", cfg.Output.CSVFile, cfg.Network.Concurrent)
	}
	if cfg.SpeedTest.Enabled {
		t.Error("-no-speed should disable speed testing")
	}
	if cfg.Unlock.Enabled {
		t.Error("-no-unlock should disable unlocking")
	}
	if cfg.Network.Preflight {
		t.Error("-no-preflight should disable the server preflight")
	}
	if cfg.Advanced.Retry.Enabled || !cfg.Advanced.Logs.Enabled || !cfg.Advanced.Logs.CapturePanic || !cfg.Advanced.Logs.CaptureNodeError || !cfg.Advanced.DebugKeepMihomoLogs {
		t.Errorf("retry/crash/debug overrides not applied: %+v", cfg.Advanced)
	}
	if cfg.Advanced.ProgressBar.Enabled || cfg.Advanced.ProgressBar.UseColor {
		t.Errorf("progress overrides not applied: %+v", cfg.Advanced.ProgressBar)
	}

	// -platforms：覆盖 platforms 列表并隐式启用解锁检测。
	cfg = config.DefaultConfig()
	cfg.Unlock.Enabled = false
	cfg.Unlock.Platforms = []string{"claude", "chatgpt_web"}
	applyCLIOverrides(cfg, cliOverrides{platforms: " Claude ,, chatgpt_web ", nodeTimeout: -1})
	if !cfg.Unlock.Enabled {
		t.Errorf("-platforms should enable unlock: %+v", cfg.Unlock)
	}
	if want := []string{"Claude", "chatgpt_web"}; !reflect.DeepEqual(cfg.Unlock.Platforms, want) {
		t.Errorf("-platforms = %#v, want %#v", cfg.Unlock.Platforms, want)
	}
	if !cfg.Network.Preflight {
		t.Error("preflight should stay enabled when -no-preflight is not given")
	}
	if cfg.Network.NodeTimeoutSec != config.DefaultConfig().Network.NodeTimeoutSec {
		t.Errorf("nodeTimeout=-1 should keep default budget, got %d", cfg.Network.NodeTimeoutSec)
	}

	// -no-unlock 仍然优先于 -platforms：平台列表被覆盖，但解锁检测保持关闭。
	cfg = config.DefaultConfig()
	applyCLIOverrides(cfg, cliOverrides{platforms: "claude", noUnlock: true, nodeTimeout: -1})
	if cfg.Unlock.Enabled {
		t.Error("-no-unlock should take precedence over -platforms")
	}
	if want := []string{"claude"}; !reflect.DeepEqual(cfg.Unlock.Platforms, want) {
		t.Errorf("-platforms with -no-unlock = %#v, want %#v", cfg.Unlock.Platforms, want)
	}
}

func TestCLIOutputNestedTemplate(t *testing.T) {
	cfg, err := config.LoadBytes([]byte("output:\n  csv_file: old.csv\n"))
	if err != nil {
		t.Fatal(err)
	}
	applyCLIOverrides(cfg, cliOverrides{output: "reports/{source}/batch/result_{time}.csv", nodeTimeout: -1})
	if cfg.Output.CSVFile != "reports/{source}/batch/result_{time}.csv" {
		t.Fatalf("CLI output path lost: %+v", cfg.Output)
	}
}

func TestPlatformCatalogHidesOptInIPColumn(t *testing.T) {
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	printPlatformCatalog()
	_ = w.Close()
	out, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, hidden := range []string{"ip_coverage", "核验覆盖", "ip_pure_score", "IPPure分", "ip_scam_score", "Scam分"} {
		if strings.Contains(text, hidden) {
			t.Fatalf("hidden or removed column %q leaked into public platform catalog: %s", hidden, text)
		}
	}
	for _, public := range []string{"ip_abuse", "ip_asn", "claude"} {
		if !strings.Contains(text, public) {
			t.Fatalf("public platform %q missing from catalog: %s", public, text)
		}
	}
}

func TestCLIPlatformOverrideKeepsInputForValidation(t *testing.T) {
	cfg := config.DefaultConfig()
	applyCLIOverrides(cfg, cliOverrides{platforms: "chatgpt_web,ip_asn", nodeTimeout: -1})
	if !cfg.Unlock.Enabled || !reflect.DeepEqual(cfg.Unlock.Platforms, []string{"chatgpt_web", "ip_asn"}) {
		t.Fatalf("explicit platform IDs were not preserved: %+v", cfg.Unlock)
	}
}

func TestCLIPlatformsExplicitCoverage(t *testing.T) {
	cfg := config.DefaultConfig()
	applyCLIOverrides(cfg, cliOverrides{platforms: "ip_coverage", nodeTimeout: -1})
	if !reflect.DeepEqual(cfg.Unlock.Platforms, []string{"ip_coverage"}) {
		t.Fatalf("explicit CLI coverage should remain in the list: %+v", cfg.Unlock)
	}
	cfg = config.DefaultConfig()
	cfg.Unlock.Platforms = []string{"ip_coverage", "claude"}
	applyCLIOverrides(cfg, cliOverrides{platforms: "claude", nodeTimeout: -1})
	if !reflect.DeepEqual(cfg.Unlock.Platforms, []string{"claude"}) {
		t.Fatalf("explicit CLI list should replace configured platforms: %+v", cfg.Unlock)
	}
}

func TestNoUnlockAndNoGeoAreIndependent(t *testing.T) {
	cfg := config.DefaultConfig()
	applyCLIOverrides(cfg, cliOverrides{noUnlock: true, nodeTimeout: -1})
	if cfg.Unlock.Enabled || cfg.Network.SkipGeo {
		t.Fatalf("-no-unlock must disable risk/media only: unlock=%v geo=%v", cfg.Unlock.Enabled, cfg.Network.SkipGeo)
	}
	cfg = config.DefaultConfig()
	applyCLIOverrides(cfg, cliOverrides{noGeo: true, nodeTimeout: -1})
	if !cfg.Unlock.Enabled || !cfg.Network.SkipGeo {
		t.Fatalf("-no-geo must disable only basic geo: unlock=%v geo=%v", cfg.Unlock.Enabled, cfg.Network.SkipGeo)
	}
	cfg = config.DefaultConfig()
	applyCLIOverrides(cfg, cliOverrides{noGeo: true, noUnlock: true, nodeTimeout: -1})
	if cfg.Unlock.Enabled || !cfg.Network.SkipGeo {
		t.Fatalf("combined flags: unlock=%v geo=%v", cfg.Unlock.Enabled, cfg.Network.SkipGeo)
	}
}

func TestOnlineValidationProviderFailureIsPartial(t *testing.T) {
	const doc = `proxies:
  - {name: inline, type: ss, server: 192.0.2.10, port: 8388, cipher: aes-128-gcm, password: pw}
proxy-providers:
  broken:
    type: http
    url: http://127.0.0.1:1/provider.yaml
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(doc)) }))
	defer srv.Close()
	cfg := config.DefaultConfig()
	cfg.Inputs.SubTimeoutSec = 2
	cfg.Inputs.Subscriptions = []string{srv.URL + "/sub"}
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	failed := probeSubscriptionsOnline(cfg)
	_ = w.Close()
	out, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatal(err)
	}
	if failed != 1 || !strings.Contains(string(out), "部分失败") || !strings.Contains(string(out), "provider") || !strings.Contains(string(out), "有效 1") || strings.Contains(string(out), "全部可用") {
		t.Fatalf("failed=%d output=%s", failed, out)
	}
}

func TestSpeedTestRuntimeBoundsRejectUnsafeValues(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	cases := []struct {
		name   string
		mutate func(*config.Config)
		field  string
	}{
		{name: "download bytes", mutate: func(c *config.Config) { c.SpeedTest.DownloadMB = maxInt }, field: "speedtest.download_mb"},
		{name: "duration", mutate: func(c *config.Config) { c.SpeedTest.TimeoutSec = maxInt }, field: "speedtest.timeout_sec"},
		{name: "stream allocation", mutate: func(c *config.Config) { c.SpeedTest.Streams = config.MaxSpeedStreams + 1 }, field: "speedtest.streams"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			tc.mutate(cfg)
			err := speedTestRuntimeBoundsError(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("unsafe speed config was not rejected for %s: %v", tc.field, err)
			}
		})
	}

	cfg := config.DefaultConfig()
	cfg.SpeedTest.Enabled = false
	cfg.SpeedTest.DownloadMB = maxInt
	cfg.SpeedTest.TimeoutSec = maxInt
	cfg.SpeedTest.Streams = maxInt
	if err := speedTestRuntimeBoundsError(cfg); err != nil {
		t.Fatalf("disabled speed test should not execute unsafe speed settings: %v", err)
	}
}

func TestDiagnosticsOverridesEnablePanicAndFailureCapture(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Advanced.Logs.Enabled = false
	cfg.Advanced.Logs.CapturePanic = false
	cfg.Advanced.Logs.CaptureNodeError = false
	applyCLIOverrides(cfg, cliOverrides{diagnostics: true, nodeTimeout: -1})
	if !cfg.Advanced.Logs.Enabled || !cfg.Advanced.Logs.CapturePanic || !cfg.Advanced.Logs.CaptureNodeError {
		t.Fatalf("-diagnostics must enable panic and failed-node capture: %+v", cfg.Advanced.Logs)
	}
}

func TestSplitCLIValues(t *testing.T) {
	if got, want := splitCLIValues("  one, ,two ,, three "), []string{"one", "two", "three"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("splitCLIValues() = %#v, want %#v", got, want)
	}
	if got := splitCLIValues(""); len(got) != 0 {
		t.Fatalf("splitCLIValues(empty) = %#v, want empty", got)
	}
}

func TestSplitURLValuesKeepsCommaInsideURL(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"单个普通链接", "https://sub.example.com/link", []string{"https://sub.example.com/link"}},
		{"查询串里带逗号", "https://sub.example.com/sub?token=a,b", []string{"https://sub.example.com/sub?token=a,b"}},
		{"路径里带逗号", "https://sub.example.com/a,b/sub", []string{"https://sub.example.com/a,b/sub"}},
		{"两个链接逗号分隔", "https://a.example.com/s,https://b.example.com/s", []string{"https://a.example.com/s", "https://b.example.com/s"}},
		{"两个裸域名逗号分隔", "a.example.com/s,b.example.com/s", []string{"a.example.com/s", "b.example.com/s"}},
		{"带空格的多个链接", " https://a.example.com/s , https://b.example.com/s ", []string{"https://a.example.com/s", "https://b.example.com/s"}},
		{"token 里带逗号", "https://h.example.com/sub?token=eyJhbGci,OiJIUzI1NiJ9", []string{"https://h.example.com/sub?token=eyJhbGci,OiJIUzI1NiJ9"}},
		{"查询串带逗号（裸域名）", "127.0.0.1:8899/q?a=1,2", []string{"127.0.0.1:8899/q?a=1,2"}},
		{"两条 localhost", "localhost:8899/a,localhost:8899/b", []string{"localhost:8899/a", "localhost:8899/b"}},
		{"空值", "  ", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := splitURLValues(tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("splitURLValues(%q) = %#v, want %#v", tc.in, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("splitURLValues(%q)[%d] = %q, want %q", tc.in, i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestBatch9SplitIPv6AndQueryComma(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"[::1]:8080/a,[2001:db8::1]/b", []string{"[::1]:8080/a", "[2001:db8::1]/b"}},
		{"https://example.com/sub?hosts=a.example,b.example", []string{"https://example.com/sub?hosts=a.example,b.example"}},
	} {
		got := splitURLValues(tc.input)
		if len(got) != len(tc.want) {
			t.Errorf("%q: %#v, want %#v", tc.input, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%q: %#v, want %#v", tc.input, got, tc.want)
			}
		}
	}
}

func TestCollectCLIURLsWithRepeatedFlag(t *testing.T) {
	var cliSubs []string
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Func("u", "sub", func(v string) error { cliSubs = append(cliSubs, v); return nil })
	if err := fs.Parse([]string{
		"-u", "https://a.example/all.yaml",
		"-u", "https://b.example/sub?token=x,y",
		"-u", "https://c.example/1,https://d.example/2",
	}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := collectCLIURLs(cliSubs)
	want := []string{
		"https://a.example/all.yaml",
		"https://b.example/sub?token=x,y",
		"https://c.example/1",
		"https://d.example/2",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("collectCLIURLs() = %#v, want %#v", got, want)
	}
}
