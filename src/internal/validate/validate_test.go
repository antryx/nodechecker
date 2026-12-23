package validate

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return p
}

// validateConfigFile 读取并校验指定配置文件，与原来的单参数 Config 入口等价；
// 生产代码统一走 ConfigWith（见 main.go 的 -validate），Config 无生产调用者已删除，
// 测试经本 helper 保持同一加载与校验路径。
func validateConfigFile(path string) *Result {
	return ConfigWith(path, nil)
}

func findIssue(issues []Issue, field string) *Issue {
	for i := range issues {
		if strings.Contains(issues[i].Field, field) {
			return &issues[i]
		}
	}
	return nil
}

func TestValidateGoodConfig(t *testing.T) {
	path := writeTemp(t, `
inputs:
  manual_nodes:
    - "vless://uuid@example.com:443?security=tls&sni=example.com#US美国01"
network:
  concurrent: 12
  speed_concurrent: 4
  dns_servers: ["223.5.5.5", "8.8.8.8"]
latency:
  enabled: true
  probe_url: "https://cp.cloudflare.com/generate_204"
  fallback_probe_url: "https://www.gstatic.com/generate_204"
  ping_count: 30
  timeout_ms: 5000
speedtest:
  enabled: true
  download_url: "https://speed.cloudflare.com/__down?bytes=20971520"
  fallback_urls: ["https://cachefly.cachefly.net/100mb.test"]
  download_mb: 20
  timeout_sec: 10
  streams: 1
unlock:
  enabled: true
  platforms: ["ip_usage", "chatgpt_web", "netflix"]
output:
  csv_file: "result.csv"
  utf8_bom: true
advanced:
  retry:
    enabled: true
    retry_dead: true
    retry_zero_speed: true
    max_attempts: 2
  logs:
    enabled: false
`)
	res := validateConfigFile(path)
	if !res.OK() {
		t.Fatalf("expected healthy config, got errors: %+v", res.Issues)
	}
	for _, is := range res.Issues {
		if is.Level == LevelError || is.Level == LevelWarn {
			t.Errorf("不应对健康配置报出 %s: %s - %s", is.Level, is.Field, is.Problem)
		}
	}
	if len(res.Summary) == 0 {
		t.Fatal("expected summary lines")
	}
}

func TestValidateCatchesProblems(t *testing.T) {
	path := writeTemp(t, `
inputs:
  subscriptions:
    - "ftp://example.com/sub"
    - "not a url with space"
  local_files:
    - "definitely-missing-nodes.txt"
network:
  concurrent: 80
  speed_concurrent: 12
  dns_servers: ["999.1.1.1"]
latency:
  enabled: false
  probe_url: "cp.cloudflare.com/generate_204"
  fallback_probe_url: "https://www.gstatic.com/generate_204"
  ping_count: 2
  timeout_ms: 200
speedtest:
  enabled: true
  download_url: "speed.cloudflare.com/down"
  download_mb: 500
  timeout_sec: 120
  streams: 8
unlock:
  enabled: true
  platforms: ["chatgpt", "netflx", "netflix", "netflix", ""]
  concurrent: 32
output:
  csv_file: "res:ult*.csv"
  utf8_bom: false
advanced:
  retry:
    enabled: true
    retry_dead: false
    retry_zero_speed: false
  logs:
    enabled: true
    dir: "bad*dir"
  debug_log_max_per_node: 5000
`)
	res := validateConfigFile(path)
	if res.OK() {
		t.Fatalf("expected errors, got none: %+v", res.Issues)
	}

	checks := []struct {
		field string
		level Level
	}{
		{"inputs.subscriptions[0]", LevelWarn},  // ftp 协议
		{"inputs.subscriptions[1]", LevelError}, // 含空格
		{"inputs.local_files[0]", LevelWarn},    // 文件不存在
		{"network.concurrent", LevelWarn},
		{"network.speed_concurrent", LevelWarn},
		{"network.dns_servers[0]", LevelWarn},
		{"latency.enabled", LevelInfo},
		{"latency.probe_url", LevelError}, // 缺协议头
		{"speedtest.download_url", LevelError},
		{"speedtest.download_mb", LevelWarn},
		{`unlock.platforms["1"]`, LevelError}, // netflx 拼错 → 给出建议
		{`unlock.platforms["3"]`, LevelWarn},  // netflix 重复
		{"output.csv_file", LevelError},       // 非法字符
		{"output.utf8_bom", LevelWarn},
		{"advanced.retry.enabled", LevelWarn},
		{"advanced.logs.dir", LevelError}, // Windows 非法字符
		{"advanced.debug_log_max_per_node", LevelWarn},
	}
	for _, c := range checks {
		is := findIssue(res.Issues, c.field)
		if is == nil {
			t.Errorf("缺少针对 %s 的校验项", c.field)
			continue
		}
		if is.Level != c.level {
			t.Errorf("%s 级别 = %s, want %s（%s）", c.field, is.Level, c.level, is.Problem)
		}
	}

	// chatgpt 不是正式 ID，校验应报错并建议 chatgpt_web。
	if is := findIssue(res.Issues, `unlock.platforms["0"]`); is == nil || is.Level != LevelError || !strings.Contains(is.Suggestion, "chatgpt_web") {
		t.Errorf("平台别名 chatgpt 应报错并建议正式 ID，got %+v", is)
	}

	// 拼写错误应给出修正建议
	if is := findIssue(res.Issues, `unlock.platforms["1"]`); is != nil && !strings.Contains(is.Suggestion, "netflix") {
		t.Errorf("建议中应包含 netflix, got %q", is.Suggestion)
	}
}

func TestValidateUnknownField(t *testing.T) {
	path := writeTemp(t, `
inputs:
  subscription: ["https://example.com/sub"]
`)
	res := validateConfigFile(path)
	if res.OK() {
		t.Fatalf("拼写错误的字段应报错, got %+v", res.Issues)
	}
	if is := findIssue(res.Issues, "config"); is == nil || is.Level != LevelError {
		t.Fatalf("expected config-level error, got %+v", res.Issues)
	}
}

func TestValidateMissingFile(t *testing.T) {
	res := validateConfigFile(filepath.Join(t.TempDir(), "nope.yaml"))
	if res.OK() {
		t.Fatal("missing config file should be an error")
	}
}

func TestRemovedConfigFieldsAreRejected(t *testing.T) {
	cases := map[string]string{
		"inputs.deduplicate": `inputs:
  deduplicate: true
`,
		"advanced.retry.speed_retry_delta": `advanced:
  retry:
    speed_retry_delta: 2
`,
		"unlock.netflix_distinguish_originals": `unlock:
  netflix_distinguish_originals: true
`,
		"output.print_table": `output:
  print_table: true
`,
		"output.split_by_source": `output:
  split_by_source: false
`,
		"output.split_write_merged": `output:
  split_write_merged: true
`,
	}
	for field, content := range cases {
		t.Run(field, func(t *testing.T) {
			res := validateConfigFile(writeTemp(t, content))
			if res.OK() {
				t.Fatalf("removed option %s should be rejected", field)
			}
			issue := findIssue(res.Issues, "config")
			if issue == nil || !strings.Contains(issue.Problem, strings.TrimPrefix(field[strings.LastIndex(field, "."):], ".")) {
				t.Fatalf("expected unknown-field error for %s, got %+v", field, res.Issues)
			}
		})
	}
}

// P95 需要足够样本量：ping_count < 20 时必须给出警告（否则该列每次运行都会大幅跳动）
func TestValidatePingCountTooLowForP95(t *testing.T) {
	body := func(pingCount int) string {
		return `
inputs:
  manual_nodes:
    - "vless://uuid@example.com:443?security=tls&sni=example.com#N1"
latency:
  enabled: true
  probe_url: "https://cp.cloudflare.com/generate_204"
  ping_count: ` + strconv.Itoa(pingCount) + `
  timeout_ms: 5000
output:
  csv_file: "result.csv"
`
	}

	// ping_count=10 → 必须报「采样次数偏少」
	res := validateConfigFile(writeTemp(t, body(10)))
	is := findIssue(res.Issues, "latency.ping_count")
	if is == nil {
		t.Fatalf("ping_count=10 应报 P95 样本不足，实际无相关 issue：%+v", res.Issues)
	}
	if is.Level != LevelWarn {
		t.Errorf("应为 LevelWarn，got %s", is.Level)
	}
	if !strings.Contains(is.Suggestion, "P95") {
		t.Errorf("建议里应说明 P95 的样本量要求，got %q", is.Suggestion)
	}

	// ping_count=30 → 不应再报任何 ping_count 问题
	res = validateConfigFile(writeTemp(t, body(30)))
	if is := findIssue(res.Issues, "latency.ping_count"); is != nil {
		t.Errorf("ping_count=30 不应报问题，got %s: %s", is.Level, is.Problem)
	}
}
func TestEmptyYAMLNotSyntaxErrorAndNoValidationDirectoryCreation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "empty.yaml")
	if e := os.WriteFile(p, []byte("# empty\n"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, issue := range validateConfigFile(p).Issues {
		if issue.Field == "config" && strings.Contains(issue.Problem, "YAML 语法") {
			t.Fatalf("empty YAML marked syntax error: %+v", issue)
		}
	}
	dir := filepath.Join(t.TempDir(), "no-create")
	cfg := config.DefaultConfig()
	cfg.Advanced.Logs.Enabled = true
	cfg.Advanced.Logs.Dir = dir
	res := &Result{}
	checkAdvanced(res, cfg)
	if _, e := os.Stat(dir); !os.IsNotExist(e) {
		t.Fatalf("validation created directory: %v", e)
	}
}
func TestSuggestShortFormBeforeFuzzy(t *testing.T) {
	if got := suggestPlatform("gpt"); !strings.Contains(got, "chatgpt_web") {
		t.Fatal(got)
	}
	if got := suggestPlatform("ip"); !strings.Contains(got, "ip_usage") {
		t.Fatal(got)
	}
}

func TestAuditValidHTTPURL(t *testing.T) {
	for _, v := range []string{"http-invalid", "http://", "https://:443/a", "https://example.com:bad/", "ftp://example.com", "https://u:p@example.com"} {
		if validHTTPURL(v) {
			t.Errorf("accepted %q", v)
		}
	}
	for _, v := range []string{"https://example.com/path", "http://127.0.0.1:8080"} {
		if !validHTTPURL(v) {
			t.Errorf("rejected %q", v)
		}
	}
}

func TestReviewWarningsUseOriginalConfig(t *testing.T) {
	p := writeTemp(t, `inputs:
  subscriptions: ["https://example.com/a b"]
latency:
  ping_count: 2
advanced:
  retry:
    enabled: true
    max_attempts: 5
`)
	r := validateConfigFile(p)
	space, ping, retry := 0, 0, 0
	for _, i := range r.Issues {
		if strings.Contains(i.Problem, "订阅链接包含空格") {
			space++
		}
		if i.Field == "latency.ping_count" {
			ping++
			if !strings.Contains(i.Suggestion, "20") {
				t.Fatal("P95 lower bound omitted")
			}
		}
		if i.Field == "advanced.retry.max_attempts" {
			retry++
			if i.Level != LevelWarn || !strings.Contains(i.Suggestion, "3") {
				t.Fatal("incorrect clamp warning")
			}
		}
	}
	if space != 1 || ping != 1 || retry != 1 {
		t.Fatalf("space=%d ping=%d retry=%d", space, ping, retry)
	}
}

// 显式列表里拼错/重复的 ID 同样要报出，且拼错的不计入「实际生效」。
func TestValidateActivePlatformsDeduplicatesAndRejectsUnknown(t *testing.T) {
	path := writeTemp(t, `
inputs:
  manual_nodes:
    - "vless://uuid@example.com:443?security=tls&sni=example.com#US美国01"
unlock:
  enabled: true
  platforms:
    - "ip_native"
    - "ip_native"
    - "ip_natve"
`)
	res := validateConfigFile(path)
	want := "解锁检测：开启（实际生效 1 项）"
	var found bool
	for _, line := range res.Summary {
		if strings.HasPrefix(line, "解锁检测：") {
			found = true
			if line != want {
				t.Fatalf("summary = %q, want %q", line, want)
			}
		}
	}
	if !found {
		t.Fatalf("summary 缺少解锁检测统计: %#v", res.Summary)
	}
	if is := findIssue(res.Issues, `unlock.platforms["2"]`); is == nil || is.Level != LevelError || !strings.Contains(is.Problem, "ip_natve") {
		t.Fatalf("拼错的平台 ID 应报错，got %+v", res.Issues)
	}
	if is := findIssue(res.Issues, `unlock.platforms["1"]`); is == nil || is.Level != LevelWarn || !strings.Contains(is.Problem, "重复") {
		t.Fatalf("重复的平台 ID 应告警，got %+v", res.Issues)
	}
}

func TestRemovedPlatformIDsAreErrors(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Unlock.Platforms = []string{"ip_native", "chatgpt_web", "hulu", "primevideo", "youtube_cdn"}
	res := &Result{}
	checkUnlock(res, cfg)
	for _, field := range []string{`unlock.platforms["2"]`, `unlock.platforms["3"]`, `unlock.platforms["4"]`} {
		issue := findIssue(res.Issues, field)
		if issue == nil || issue.Level != LevelError {
			t.Errorf("removed platform %s should be an error, got %+v", field, issue)
		}
	}
}

func TestLooksLikeIPAndOutputSourceDirValidation(t *testing.T) {
	for _, valid := range []string{"223.5.5.5", "223.5.5.5:5353", "2001:4860:4860::8888", "[2001:4860:4860::8888]:53"} {
		if !looksLikeIP(valid) {
			t.Errorf("looksLikeIP(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "999.1.1.1", "foo:bar", "example.com:443"} {
		if looksLikeIP(invalid) {
			t.Errorf("looksLikeIP(%q) = true, want false", invalid)
		}
	}

	parent := t.TempDir()
	existingDir := filepath.Join(parent, "x")
	if err := os.MkdirAll(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Inputs.ManualNodes = []string{"vless://uuid@example.com:443?security=tls&sni=example.com#N1"}
	cfg.Output.CSVFile = filepath.Join(parent, "{source}", "result.csv")
	res := &Result{}
	checkOutput(res, cfg)
	if is := findIssue(res.Issues, "output.csv_file"); is != nil && strings.Contains(is.Problem, "不存在") {
		t.Fatalf("existing {source}-substituted dir should not warn: %+v", is)
	}
}

func TestValidateUnknownIPCoverageSwitch(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		unknown    bool
	}{
		{"absent", "unlock: {}\n", false},
		{"true", "unlock:\n  show_ip_coverage: true\n", true},
		{"false with explicit list", "unlock:\n  show_ip_coverage: false\n  platforms: [ip_native, ip_coverage]\n", true},
		{"null", "unlock:\n  show_ip_coverage: null\n", true},
		{"invalid value is still unknown", "unlock:\n  show_ip_coverage: [legacy]\n", true},
		{"merged key", "unlock:\n  <<: &old {show_ip_coverage: true}\n", true},
		{"other typo remains unknown", "unlock:\n  show_ip_coverage: true\n  show_ip_coverag: false\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			res := validateConfigFile(path)
			unknown := 0
			for _, issue := range res.Issues {
				if issue.Field == "config" && issue.Level == LevelError && strings.Contains(issue.Problem, "field show_ip_coverage not found") {
					unknown++
				}
				if issue.Field == "unlock.show_ip_coverage" {
					t.Fatalf("unknown key must not receive a dedicated warning: %v", issue)
				}
			}
			if (unknown == 1) != tc.unknown || unknown > 1 {
				t.Fatalf("strict unknown field errors=%d, want %v: %v", unknown, tc.unknown, res.Issues)
			}
			if tc.name == "other typo remains unknown" && (res.OK() || !strings.Contains(findIssue(res.Issues, "config").Problem, "show_ip_coverag")) {
				t.Fatalf("other typo must also remain an error: %v", res.Issues)
			}
		})
	}
}

func TestValidateSpeedLimitCanonicalField(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		unknown    bool
	}{
		{"new field", "speedtest:\n  total_speed_limit_mib_s: 2.5\n", false},
		{"old field", "speedtest:\n  total_speed_limit_mbps: 8\n", true},
		{"both fields", "speedtest:\n  total_speed_limit_mbps: 8\n  total_speed_limit_mib_s: 3\n", true},
		{"merged old field", "speedtest:\n  <<: &old {total_speed_limit_mbps: 8}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := validateConfigFile(writeTemp(t, tc.yaml))
			var unknown bool
			for _, is := range res.Issues {
				if is.Field == "config" && is.Level == LevelError && strings.Contains(is.Problem, "field total_speed_limit_mbps not found") {
					unknown = true
				}
			}
			if unknown != tc.unknown || (tc.unknown && res.OK()) {
				t.Fatalf("unknown=%v want %v: %+v", unknown, tc.unknown, res.Issues)
			}
			if tc.name == "new field" && (findIssue(res.Issues, "speedtest.total_speed_limit_mib_s") == nil || !strings.Contains(findIssue(res.Issues, "speedtest.total_speed_limit_mib_s").Problem, "2.5 MiB/s")) {
				t.Fatalf("new speed limit not reported in MiB/s: %+v", res.Issues)
			}
		})
	}
}

func TestValidateRemovedSplitSubdirIsUnknown(t *testing.T) {
	for _, value := range []string{`""`, `"batch"`, `"../../escaped"`, `null`, `[batch]`} {
		path := writeTemp(t, "output:\n  csv_file: result.csv\n  split_subdir: "+value+"\n")
		res := validateConfigFile(path)
		if is := findIssue(res.Issues, "config"); is == nil || is.Level != LevelError || !strings.Contains(is.Problem, "field split_subdir not found") {
			t.Fatalf("value=%q: unknown field error missing: %+v", value, res.Issues)
		}
		if is := findIssue(res.Issues, "output.split_subdir"); is != nil {
			t.Fatalf("value=%q: dedicated migration message should not exist: %+v", value, res.Issues)
		}
		if res.OK() {
			t.Fatalf("value=%q: removed key should be a strict error: %+v", value, res.Issues)
		}
	}

	for _, yaml := range []string{
		"output:\n  csv_file: result.csv\n  split_subdir: batch\n  split_subdr: typo\n",
		"output:\n  <<: &old {split_subdir: batch}\n  csv_file: result.csv\n",
	} {
		res := validateConfigFile(writeTemp(t, yaml))
		is := findIssue(res.Issues, "config")
		if res.OK() || is == nil || !strings.Contains(is.Problem, "split_subdir") {
			t.Fatalf("unknown field (including YAML merges) must remain an error: %+v", res.Issues)
		}
		if strings.Contains(yaml, "split_subdr") && !strings.Contains(is.Problem, "split_subdr") {
			t.Fatalf("unrelated typos must still be errors: %+v", res.Issues)
		}
	}
	if res := validateConfigFile(writeTemp(t, "output:\n  csv_file: result.csv\n")); findIssue(res.Issues, "output.split_subdir") != nil {
		t.Fatalf("current config should not report the removed key: %+v", res.Issues)
	}
}
