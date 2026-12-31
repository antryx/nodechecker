package config

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestDefaultOutputPathAndExplicitOverride(t *testing.T) {
	if got := DefaultConfig().Output.CSVFile; got != "output/{source}_{time}.csv" {
		t.Fatalf("default path: %q", got)
	}
	for _, tc := range []struct{ name, content, want string }{
		{"missing", "output: {}\n", "output/{source}_{time}.csv"},
		{"blank", "output:\n  csv_file: ''\n", "output/{source}_{time}.csv"},
		{"custom", "output:\n  csv_file: 'other/report.csv'\n", "other/report.csv"},
		{"old", "output:\n  csv_file: 'result.csv'\n", "result.csv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(p, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Output.CSVFile != tc.want {
				t.Fatalf("got %q want %q", cfg.Output.CSVFile, tc.want)
			}
		})
	}
}

func TestUnknownOutputKeyIsIgnored(t *testing.T) {
	for _, tc := range []struct{ name, yaml, want string }{
		{"absent", "output:\n  csv_file: 'other/report.csv'\n", "other/report.csv"},
		{"empty", "output:\n  split_subdir: ''\n", DefaultCSVFile},
		{"null", "output:\n  split_subdir: null\n", DefaultCSVFile},
		{"with path", "output:\n  csv_file: 'custom/{source}_{time}.csv'\n  split_subdir: legacy\n", "custom/{source}_{time}.csv"},
		{"unsafe value ignored", "output:\n  csv_file: result.csv\n  split_subdir: '../../escaped'\n", "result.csv"},
		{"non-string ignored", "output:\n  split_subdir: [legacy, other]\n", DefaultCSVFile},
		{"merged key", "output:\n  <<: &old {split_subdir: legacy}\n  csv_file: result.csv\n", "result.csv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Output.CSVFile != tc.want {
				t.Fatalf("path=%q, want %q", cfg.Output.CSVFile, tc.want)
			}
		})
	}
}

// TestBundledConfigMatchesDefaults 整体比对仓库根目录随包发布的 config.yaml（唯一真源，不在 src 下保留副本）
// 与代码内默认值：任何一边改了取值而另一边没跟上，这里都会失败。
func TestBundledConfigMatchesDefaults(t *testing.T) {
	got, err := Load(filepath.Join("..", "..", "..", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	want := DefaultConfig()
	want.Normalize()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("随包 config.yaml 与 DefaultConfig() 不一致：\n got: %+v\nwant: %+v", got, want)
	}
}

// TestMihomoVersionMatchesGoMod 保证 MihomoVersion 与 go.mod 中的内核依赖版本同步，
// 避免 -version 输出、默认订阅 UA 与实际编译进去的内核三者不一致。
func TestMihomoVersionMatchesGoMod(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*github\.com/metacubex/mihomo\s+(v\S+)`).FindSubmatch(data)
	if m == nil {
		t.Fatal("go.mod 中找不到 github.com/metacubex/mihomo 依赖")
	}
	if got := string(m[1]); got != MihomoVersion {
		t.Fatalf("go.mod 的 mihomo 版本为 %s，与 MihomoVersion 常量 %s 不一致", got, MihomoVersion)
	}
	if DefaultSubUserAgent != "clash.meta/"+MihomoVersion {
		t.Fatalf("DefaultSubUserAgent = %q，应基于 MihomoVersion 派生", DefaultSubUserAgent)
	}
}

func TestNetworkSkipGeoConfig(t *testing.T) {
	if DefaultConfig().Network.SkipGeo {
		t.Fatal("basic geo must be enabled by default")
	}
	for _, tc := range []struct {
		content string
		want    bool
	}{{"network:\n  skip_geo: true\n", true}, {"network:\n  skip_geo: false\n", false}, {"network: {}\n", false}} {
		cfg, err := LoadBytes([]byte(tc.content))
		if err != nil || cfg.Network.SkipGeo != tc.want {
			t.Fatalf("%q: skip_geo=%v err=%v", tc.content, cfg.Network.SkipGeo, err)
		}
	}
}

func TestDefaultPlatformsIncludeIPIntel(t *testing.T) {
	cfg := DefaultConfig()
	if got, want := len(cfg.Unlock.Platforms), 7; got != want {
		t.Fatalf("默认平台数 = %d，期望启用 7 项（5 项 IP 情报 + 2 项 AI）", got)
	}
	for _, id := range []string{"ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse"} {
		found := false
		for _, configured := range cfg.Unlock.Platforms {
			if configured == id {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("IP 情报平台 %q 应默认开启", id)
		}
	}
	if hasIPCoveragePlatform(cfg.Unlock.Platforms) {
		t.Fatal("核验覆盖应默认关闭且不在实际检测项中")
	}
}

func TestRawScorePlatformsAreNotDefault(t *testing.T) {
	for _, id := range []string{"ip_pure_score", "ip_scam_score"} {
		for _, configured := range DefaultConfig().Unlock.Platforms {
			if configured == id {
				t.Fatalf("removed score %q should not be enabled by default", id)
			}
		}
	}
}

func TestIPCoverageOnlyEnabledByPlatformList(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		present    bool
	}{
		{"default", "unlock: {}\n", false},
		{"unknown true", "unlock:\n  show_ip_coverage: true\n", false},
		{"unknown false", "unlock:\n  show_ip_coverage: false\n", false},
		{"unknown null", "unlock:\n  show_ip_coverage: null\n", false},
		{"unknown non-bool", "unlock:\n  show_ip_coverage: [legacy]\n", false},
		{"unknown merged", "unlock:\n  <<: &old {show_ip_coverage: true}\n", false},
		{"explicit list", "unlock:\n  platforms: [ip_native, ip_coverage]\n", true},
		{"old alias is not canonical", "unlock:\n  platforms: [ip_native, coverage]\n", false},
		{"unknown false does not suppress list", "unlock:\n  show_ip_coverage: false\n  platforms: [ip_native, ip_coverage, ip_cov]\n", true},
		{"unknown true does not add to empty list", "unlock:\n  show_ip_coverage: true\n  platforms: []\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if got := hasIPCoveragePlatform(cfg.Unlock.Platforms); got != tc.present {
				t.Fatalf("coverage=%v, want %v: %v", got, tc.present, cfg.Unlock.Platforms)
			}
			if tc.name == "unknown false does not suppress list" && !reflect.DeepEqual(cfg.Unlock.Platforms, []string{"ip_native", "ip_coverage", "ip_cov"}) {
				t.Fatalf("unknown switch should leave explicit platforms intact: %v", cfg.Unlock.Platforms)
			}
			if tc.name == "unknown true does not add to empty list" && len(cfg.Unlock.Platforms) != 0 {
				t.Fatalf("unknown switch should not add platforms: %v", cfg.Unlock.Platforms)
			}
		})
	}
}

func hasIPCoveragePlatform(platforms []string) bool {
	for _, id := range platforms {
		if strings.EqualFold(strings.TrimSpace(id), "ip_coverage") {
			return true
		}
	}
	return false
}

func TestSpeedLimitCanonicalField(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       float64
	}{
		{"default", "speedtest: {}\n", 0},
		{"new field", "speedtest:\n  total_speed_limit_mib_s: 2.5\n", 2.5},
		{"old field ignored", "speedtest:\n  total_speed_limit_mbps: 8\n", 0},
		{"old field does not override", "speedtest:\n  total_speed_limit_mbps: 8\n  total_speed_limit_mib_s: 3\n", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.SpeedTest.TotalSpeedLimitMiBS != tc.want {
				t.Fatalf("limit=%v, want %v", cfg.SpeedTest.TotalSpeedLimitMiBS, tc.want)
			}
		})
	}
}

// TestNormalizeEmptyListsAreNonNil 列表字段留空时统一成非 nil 空切片，便于与随包配置整体比对。
func TestNormalizeEmptyListsAreNonNil(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Inputs.Subscriptions = nil
	cfg.Inputs.LocalFiles = nil
	cfg.Inputs.ManualNodes = nil
	cfg.Network.DNSServers = nil
	cfg.SpeedTest.FallbackURLs = nil
	cfg.Unlock.Platforms = nil
	cfg.Inputs.SourceNames = nil
	cfg.Normalize()
	if cfg.Inputs.Subscriptions == nil || cfg.Inputs.LocalFiles == nil || cfg.Inputs.ManualNodes == nil ||
		cfg.Network.DNSServers == nil || cfg.SpeedTest.FallbackURLs == nil || cfg.Unlock.Platforms == nil || cfg.Inputs.SourceNames == nil {
		t.Fatalf("Normalize 后列表/映射字段不应为 nil: %+v", cfg)
	}
	if len(cfg.Inputs.Subscriptions)+len(cfg.Inputs.LocalFiles)+len(cfg.Inputs.ManualNodes)+len(cfg.Network.DNSServers)+len(cfg.SpeedTest.FallbackURLs)+len(cfg.Unlock.Platforms) != 0 {
		t.Fatalf("Normalize 不应凭空填充列表内容")
	}
}

func TestShowUnlockRegionDefaultAndConfigValues(t *testing.T) {
	if !DefaultConfig().Output.ShowUnlockRegion {
		t.Fatal("ShowUnlockRegion 默认应为 true")
	}
	for _, tc := range []struct {
		name    string
		content string
		want    bool
	}{
		{"no key keeps default", "output:\n  utf8_bom: true\n", true},
		{"explicit true", "output:\n  show_unlock_region: true\n", true},
		{"explicit false restores symbol only", "output:\n  show_unlock_region: false\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Output.ShowUnlockRegion; got != tc.want {
				t.Fatalf("ShowUnlockRegion=%v want %v", got, tc.want)
			}
		})
	}
}
