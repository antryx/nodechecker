package main

import (
	"os"
	"path/filepath"
	"reflect"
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
	cfg.Unlock.EnableAllPlatforms = false
	cfg.Unlock.Platforms = []string{"netflix", "disney"}
	cfg.Advanced.Retry.Enabled = true
	cfg.Output.SplitBySource = false

	commaPath := filepath.Join(t.TempDir(), "local,nodes.yaml")
	if err := os.WriteFile(commaPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	applyCLIOverrides(cfg, cliOverrides{
		files:         []string{"extra-a.yaml, extra-b.yaml", commaPath},
		subs:          " https://cli.example/one, ,https://cli.example/two ",
		output:        "cli.csv",
		concurrent:    24,
		noSpeed:       true,
		allPlatforms:  true,
		noUnlock:      true, // Explicit skip remains higher priority than -all-platforms.
		noPreflight:   true,
		noRetry:       true,
		crashLog:      true,
		splitBySource: true,
		debug:         true,
		noProgress:    true,
		noColor:       true,
	})

	if want := []string{"from-config.yaml", "extra-a.yaml", "extra-b.yaml", commaPath}; !reflect.DeepEqual(cfg.Inputs.LocalFiles, want) {
		t.Errorf("local files = %#v, want %#v", cfg.Inputs.LocalFiles, want)
	}
	if want := []string{"https://config.example/sub", "https://cli.example/one", "https://cli.example/two"}; !reflect.DeepEqual(cfg.Inputs.Subscriptions, want) {
		t.Errorf("subscriptions = %#v, want %#v", cfg.Inputs.Subscriptions, want)
	}
	if cfg.Output.CSVFile != "cli.csv" || cfg.Network.Concurrent != 24 {
		t.Errorf("scalar overrides not applied: output=%q concurrent=%d", cfg.Output.CSVFile, cfg.Network.Concurrent)
	}
	if cfg.SpeedTest.Enabled {
		t.Error("-no-speed should disable speed testing")
	}
	if cfg.Unlock.Enabled {
		t.Error("-no-unlock should take precedence over -all-platforms")
	}
	if !cfg.Unlock.EnableAllPlatforms {
		t.Error("-all-platforms should set EnableAllPlatforms even when -no-unlock disables unlocking")
	}
	if cfg.Network.Preflight {
		t.Error("-no-preflight should disable the server preflight")
	}
	if cfg.Advanced.Retry.Enabled || !cfg.Advanced.CrashLog.Enabled || !cfg.Advanced.CrashLog.CaptureNodeError || !cfg.Advanced.DebugKeepMihomoLogs {
		t.Errorf("retry/crash/debug overrides not applied: %+v", cfg.Advanced)
	}
	if !cfg.Output.SplitBySource || cfg.Advanced.ProgressBar.Enabled || cfg.Advanced.ProgressBar.UseColor {
		t.Errorf("split/progress overrides not applied: output=%+v progress=%+v", cfg.Output, cfg.Advanced.ProgressBar)
	}

	// -platforms：覆盖 platforms 列表、取消全开，并隐式启用解锁检测。
	cfg = config.DefaultConfig()
	cfg.Unlock.Enabled = false
	cfg.Unlock.EnableAllPlatforms = true
	cfg.Unlock.Platforms = []string{"netflix", "disney"}
	applyCLIOverrides(cfg, cliOverrides{platforms: " Netflix ,, youtube_cdn "})
	if !cfg.Unlock.Enabled || cfg.Unlock.EnableAllPlatforms {
		t.Errorf("-platforms should enable unlock and clear enable_all_platforms: %+v", cfg.Unlock)
	}
	if want := []string{"Netflix", "youtube_cdn"}; !reflect.DeepEqual(cfg.Unlock.Platforms, want) {
		t.Errorf("-platforms = %#v, want %#v", cfg.Unlock.Platforms, want)
	}
	if !cfg.Network.Preflight {
		t.Error("preflight should stay enabled when -no-preflight is not given")
	}

	// -no-unlock 仍然优先于 -platforms：平台列表被覆盖，但解锁检测保持关闭。
	cfg = config.DefaultConfig()
	applyCLIOverrides(cfg, cliOverrides{platforms: "netflix", noUnlock: true})
	if cfg.Unlock.Enabled {
		t.Error("-no-unlock should take precedence over -platforms")
	}
	if want := []string{"netflix"}; !reflect.DeepEqual(cfg.Unlock.Platforms, want) {
		t.Errorf("-platforms with -no-unlock = %#v, want %#v", cfg.Unlock.Platforms, want)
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
