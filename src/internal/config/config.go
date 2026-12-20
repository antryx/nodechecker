// Package config 负责 config.yaml 的读取、默认值与边界值规范化。
//
// 仓库根目录随包发布的 config.yaml 是面向用户的唯一真源，DefaultConfig 是程序内回退值，
// 两者的取值必须完全一致（TestBundledConfigMatchesDefaults 会整体比对，不要只改一边）。
package config

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// MihomoVersion 内核版本：必须与 go.mod 中 github.com/metacubex/mihomo 的版本一致
	//（TestMihomoVersionMatchesGoMod 校验）。-version 输出与默认订阅 UA 都从这里派生，避免多处手改漂移。
	MihomoVersion = "v1.19.34"
	// DefaultSubUserAgent 拉取远程订阅的默认 User-Agent；parser 也会用它作为回退 UA 再试一次。
	DefaultSubUserAgent = "clash.meta/" + MihomoVersion
	// DefaultIPAPIURL ip-api.com 协议兼容端点（免费版仅明文 HTTP；付费 Pro 可换 HTTPS）。
	DefaultIPAPIURL = "http://ip-api.com/json/?fields=status,countryCode,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
	// DefaultIPHTTPSURL 免费 HTTPS 伴生查询端点（ipinfo.io，无需 key）。
	DefaultIPHTTPSURL = "https://ipinfo.io/json"
	// DefaultCSVFile 默认 CSV 路径模板：按来源与导出时间分别命名。
	DefaultCSVFile = "output/{source}_{time}.csv"
)

// Config 定义全局配置结构
type Config struct {
	Inputs    InputsConfig    `yaml:"inputs"`
	Network   NetworkConfig   `yaml:"network"`
	Latency   LatencyConfig   `yaml:"latency"`
	SpeedTest SpeedTestConfig `yaml:"speedtest"`
	Unlock    UnlockConfig    `yaml:"unlock"`
	Output    OutputConfig    `yaml:"output"`
	Advanced  AdvancedConfig  `yaml:"advanced"`

	// LegacyLogKeyUsed 表示本次配置里出现了旧键 advanced.crash_log（已更名为 advanced.logs）。
	// 不参与 YAML 解析，由 applyLegacyAliases 置位，供 main 打印迁移提示、-validate 报警告。
	LegacyLogKeyUsed bool `yaml:"-"`
}

// AdvancedConfig 失败重测、诊断日志与进度条等高级选项
type AdvancedConfig struct {
	Retry               RetryConfig       `yaml:"retry"`                  // 失败节点自动重测
	Logs                LogsConfig        `yaml:"logs"`                   // 诊断日志（崩溃堆栈 + 失败明细；旧键 crash_log 仍兼容）
	ProgressBar         ProgressBarConfig `yaml:"progress_bar"`           // 实时进度条
	DebugLogMaxPerNode  int               `yaml:"debug_log_max_per_node"` // 单个节点日志最多记录的内核日志行数
	DebugKeepMihomoLogs bool              `yaml:"debug_keep_mihomo_logs"` // 是否保留（并写入日志）Mihomo 内核自身的日志
	// Debug 是「详细诊断」总开关，等价于命令行的 -debug：开启后展开成
	// logs.enabled + logs.capture_node_error + debug_keep_mihomo_logs，
	// 即逐节点链路、内核日志、失败明细一次性打开。想要单项控制就别开它，直接写下面的键。
	Debug bool `yaml:"debug"`
}

// RetryConfig 失败节点自动重测配置
type RetryConfig struct {
	Enabled        bool `yaml:"enabled"`          // 是否启用失败自动重测
	RetryDead      bool `yaml:"retry_dead"`       // 握手失败的节点重测一次（多半是瞬时抖动）
	RetryZeroSpeed bool `yaml:"retry_zero_speed"` // 延迟正常但带宽测成 0.00 的节点重测一次
	MaxAttempts    int  `yaml:"max_attempts"`     // 单个节点总尝试次数上限（含首次，建议 2）
}

// DefaultLogDir 是诊断日志的默认根目录名。
// 里面放的是本次运行的 env.txt / index.md / failed-nodes.log / node-traces/ / panic.txt，
// 因此叫 logs 而不是 crash-logs：绝大多数时候这里根本没有崩溃，是排查用的运行日志。
const DefaultLogDir = "logs"

// LogsConfig 诊断日志配置（目录名与键名都叫 logs；旧键 advanced.crash_log 仍被兼容，见 applyLegacyAliases）
//
// 历史包袱：这个键曾叫 crash_log，但目录里绝大多数时候并没有崩溃，装的是
// env.txt / index.md / failed-nodes.log / node-traces/ / panic.txt，因此按内容改名为 logs。
type LogsConfig struct {
	Enabled          bool   `yaml:"enabled"`            // 是否启用崩溃日志（panic 堆栈 + 异常节点明细落盘）
	Dir              string `yaml:"dir"`                // 日志目录（默认 logs，见 DefaultLogDir）
	CapturePanic     bool   `yaml:"capture_panic"`      // 捕获未预期 panic 并写盘（便于反馈问题）
	CaptureNodeError bool   `yaml:"capture_node_error"` // 记录失败节点的原因汇总到 failed-nodes.log
}

// ProgressBarConfig 实时进度条配置
type ProgressBarConfig struct {
	Enabled  bool `yaml:"enabled"`   // 是否显示单行实时进度条
	UseColor bool `yaml:"use_color"` // 是否使用 ANSI 颜色（Windows 10+ / Windows Terminal 支持）
}

// InputsConfig 节点来源配置（支持远程订阅链接、本地文件、配置内直接粘贴）
type InputsConfig struct {
	Subscriptions   []string `yaml:"subscriptions"`    // 远程订阅链接列表（支持 Clash YAML / V2Ray Base64 / Surfboard / Sing-Box / QuanX / SSD 等）
	LocalFiles      []string `yaml:"local_files"`      // 本地节点文件路径列表（任意格式自动识别）
	ManualNodes     []string `yaml:"manual_nodes"`     // 直接粘贴的单条节点链接或配置行
	SubUserAgent    string   `yaml:"sub_user_agent"`   // 拉取远程订阅时的默认 User-Agent
	SubTimeoutSec   int      `yaml:"sub_timeout_sec"`  // 拉取订阅超时时间（秒）
	SubProxy        string   `yaml:"sub_proxy"`        // 拉取远程订阅时使用的前置代理（如 http://127.0.0.1:7890，留空直连）
	ExpandProviders bool     `yaml:"expand_providers"` // 若 Clash 配置含 proxy-providers 远程订阅，是否自动展开拉取
	// AllowPrivateHosts 拉取远程订阅时是否允许访问内网/保留地址（默认 false）。
	// 默认只放行公网与本机回环（127.0.0.1 / ::1）：169.254.169.254（云元数据）、10/8、172.16/12、
	// 192.168/16、100.64/10、198.18/15 等一律拒绝，避免订阅链接被用来访问内网服务。
	// 订阅放在局域网设备上（如 http://192.168.1.10:8000/sub）时才需要改成 true。
	AllowPrivateHosts bool `yaml:"allow_private_hosts"`

	// SourceNames 为每个订阅链接 / 本地文件起一个易读别名，用于控制台展示与拆分导出时的文件名
	// 例如: {"https://sub.example.com/link?token=xx": "机场A", "nodes.txt": "自建"}
	SourceNames map[string]string `yaml:"source_names"`
}

// NetworkConfig 全局并发与底层网络配置
type NetworkConfig struct {
	Concurrent      int      `yaml:"concurrent"`       // 同时进行延迟与解锁检测的节点并发数
	SpeedConcurrent int      `yaml:"speed_concurrent"` // 同时进行下载带宽测速的节点数（避免抢占本地带宽导致测速偏低）
	EnableIPv6      bool     `yaml:"enable_ipv6"`      // 是否启用 IPv6 解析
	DNSServers      []string `yaml:"dns_servers"`      // 解析节点服务器域名所用的上游 DNS
	NodeTimeoutSec  int      `yaml:"node_timeout_sec"` // 单节点整轮检测（延迟→落地→解锁→测速）总预算秒数，0 表示不限制；到期截断后续阶段、保留已得结果、不判死
	Preflight       bool     `yaml:"preflight"`        // 测速前是否对服务器域名做可达性预检并钉住可达 IP（-no-preflight 可临时关闭）
}

// LatencyConfig TTFB 与 P95 延迟检测配置
type LatencyConfig struct {
	Enabled          bool   `yaml:"enabled"`            // 是否启用 TTFB / P95 检测
	ProbeURL         string `yaml:"probe_url"`          // HTTPS 探测地址（首包测 TTFB，后续尽量复用连接采样 RTT 算 P95）
	FallbackProbeURL string `yaml:"fallback_probe_url"` // 主探测地址不可达时的备用探测地址
	PingCount        int    `yaml:"ping_count"`         // 每个节点的延迟采样次数（≥20 时 P95 才有统计意义；默认 30）
	TimeoutMS        int    `yaml:"timeout_ms"`         // 单次探测超时时间（毫秒）
}

// SpeedTestConfig 下载带宽测速配置
type SpeedTestConfig struct {
	Enabled             bool     `yaml:"enabled"`                // 是否启用下载带宽测速
	DownloadURL         string   `yaml:"download_url"`           // 主测速文件地址
	FallbackURLs        []string `yaml:"fallback_urls"`          // 主测速地址不可达时的备用测速 CDN
	DownloadMB          int      `yaml:"download_mb"`            // 每次尝试单个测速地址的响应体预算（MB，换源和重测另计）
	TimeoutSec          int      `yaml:"timeout_sec"`            // 单节点测速超时时间（秒）
	Streams             int      `yaml:"streams"`                // 单节点测速并发流数（默认 1，大带宽专线可设为 2~4）
	TotalSpeedLimitMBps float64  `yaml:"total_speed_limit_mbps"` // 全局总带宽限速（MB/s，0 表示不限速）
	SkipIfDead          bool     `yaml:"skip_if_dead"`           // 若节点 100% 探测失败、不可连通，直接记带宽为 0、解锁列全部为 -（仍保留输出行，仅省去无效等待）
	RandomSpeedURL      bool     `yaml:"random_speed_url"`       // 为每个节点从 download_url + fallback_urls 池中随机选一个测速源，避免整批节点压同一 CDN（失败后仍按原回退链）
}

// UnlockConfig 媒体与 AI 解锁检测配置
type UnlockConfig struct {
	Enabled    bool     `yaml:"enabled"`     // 是否启用媒体/AI解锁检测
	Concurrent int      `yaml:"concurrent"`  // 单个节点内部同时并发检测的平台数
	TimeoutSec int      `yaml:"timeout_sec"` // 单个平台检测超时时间（秒）
	Retries    int      `yaml:"retries"`     // 网络瞬时抖动重试次数
	Platforms  []string `yaml:"platforms"`   // 按顺序启用并输出到 CSV 的平台 ID 列表
	// IPApiURL IP 情报端点（ip-api.com 协议兼容）。免费版 ip-api.com 仅支持明文 HTTP（HTTPS 需付费 Pro），
	// 介意中间人可见/篡改时，可设为 "off" 关闭，或改为 HTTPS 付费端点/兼容镜像。
	// 端点返回的 JSON 必须包含 status/countryCode/isp/org/as/reverse/mobile/proxy/hosting/query 字段。
	IPApiURL string `yaml:"ip_api_url"`
	// IPHTTPSURL 免费 HTTPS 伴生查询端点（ipinfo.io 协议兼容，默认 https://ipinfo.io/json，无需 key，
	// 匿名约 5 万次/月）。与 ip-api 并发查询、互相印证；设为 "off" 可关闭。
	// 端点返回 JSON 需包含 ip/country/org，可选 hostname/city/region。
	IPHTTPSURL string `yaml:"ip_https_url"`
}

// OutputConfig 结果输出与 CSV 报表格式配置
type OutputConfig struct {
	CSVFile             string `yaml:"csv_file"`              // 导出的 CSV 文件路径
	UTF8BOM             bool   `yaml:"utf8_bom"`              // 写入 UTF-8 BOM 头（确保 Windows Excel 直接双击打开中文及 √/× 不乱码）
	IncludeTypeColumn   bool   `yaml:"include_type_column"`   // 是否输出“类型”列（如 vless, anytls, hysteria2, ss）
	IncludeServerColumn bool   `yaml:"include_server_column"` // 是否输出“入口地址”列（server:port）
	IncludeIPColumn     bool   `yaml:"include_ip_column"`     // 是否输出“落地IP”列
	ShowUnlockRegion    bool   `yaml:"show_unlock_region"`    // 解锁成功时附平台访问者证据支持的 ISO-2 地区（如 "√ US"；无独立来源时不附）

	// SplitSubdir 拆分导出时的子目录名（为空表示与报表同目录）
	SplitSubdir string `yaml:"split_subdir"`
}

// DefaultConfig 返回默认配置
func DefaultConfig() *Config {
	return &Config{
		Inputs: InputsConfig{
			Subscriptions:   []string{},
			LocalFiles:      []string{},
			ManualNodes:     []string{},
			SubUserAgent:    DefaultSubUserAgent,
			SubTimeoutSec:   25,
			SubProxy:        "",
			ExpandProviders: true,
			SourceNames:     map[string]string{},
		},
		Network: NetworkConfig{
			Concurrent:      12,
			SpeedConcurrent: 4,
			NodeTimeoutSec:  180,
			EnableIPv6:      false,
			Preflight:       true,
			DNSServers:      DefaultDNSServers(),
		},
		Latency: LatencyConfig{
			Enabled:          true,
			ProbeURL:         "https://cp.cloudflare.com/generate_204",
			FallbackProbeURL: "https://www.gstatic.com/generate_204",
			PingCount:        30,
			TimeoutMS:        5000,
		},
		SpeedTest: SpeedTestConfig{
			Enabled:     true,
			DownloadURL: "https://speed.cloudflare.com/__down?bytes=20971520",
			FallbackURLs: []string{
				"https://cachefly.cachefly.net/100mb.test",
				"https://ash-speed.hetzner.com/100MB.bin",
				"https://proof.ovh.net/files/100Mb.dat",
			},
			DownloadMB:          20,
			TimeoutSec:          10,
			Streams:             1,
			TotalSpeedLimitMBps: 0,
			RandomSpeedURL:      false,
			SkipIfDead:          true,
		},
		Unlock: UnlockConfig{
			Enabled:    true,
			Concurrent: 8,
			TimeoutSec: 10,
			Retries:    2,
			Platforms: []string{
				"ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse", "ip_coverage",
				"chatgpt_web",
				"gemini", "claude",
				"netflix",
				"disney",
			},
			// 默认沿用 ip-api.com 免费明文 HTTP 端点（HTTPS 需付费 Pro）；见 config.yaml 说明
			IPApiURL: DefaultIPAPIURL,
			// 免费 HTTPS 伴生源（ipinfo.io 匿名约 5 万次/月）；与 ip-api 并发双查；设为 "off" 关闭
			IPHTTPSURL: DefaultIPHTTPSURL,
		},
		Advanced: AdvancedConfig{
			Retry: RetryConfig{
				Enabled:        true,
				RetryDead:      true,
				RetryZeroSpeed: true,
				MaxAttempts:    2,
			},
			Logs: LogsConfig{
				Enabled:          false,
				Dir:              DefaultLogDir,
				CapturePanic:     true,
				CaptureNodeError: true,
			},
			ProgressBar: ProgressBarConfig{
				Enabled:  true,
				UseColor: true,
			},
			DebugLogMaxPerNode:  200,
			DebugKeepMihomoLogs: false,
		},
		Output: OutputConfig{
			CSVFile:             DefaultCSVFile,
			UTF8BOM:             true,
			IncludeTypeColumn:   true,
			IncludeServerColumn: false,
			IncludeIPColumn:     false,
			ShowUnlockRegion:    true,
			SplitSubdir:         "",
		},
	}
}

// MaxNodeTimeoutSec 是 time.Duration(n) * time.Second 在 64 位下不溢出的最大正秒数。
const MaxNodeTimeoutSec = int(math.MaxInt64 / int64(time.Second))

// MaxSpeedTimeoutSec 是 speedtest.timeout_sec 在 64 位时长换算下不溢出的最大正秒数。
const MaxSpeedTimeoutSec = MaxNodeTimeoutSec

// MaxUnlockRetries 同时保证 retries+1 和最大随机退避（i*250ms + 最多 249ms）不溢出 int64。
// 校验会明确拒绝更大的值；运行时归一化是直接调用方的第二道边界。
const MaxUnlockRetries int64 = (int64(math.MaxInt64) - int64(249*time.Millisecond)) / int64(250*time.Millisecond)

// MaxSpeedDownloadMB 是 speedtest.download_mb 换算为字节时不溢出的最大正 MB 数。
const MaxSpeedDownloadMB = int(math.MaxInt64 / (1024 * 1024))

// MaxSpeedStreams 是单节点并发测速流的硬上限，防止异常配置创建海量协程。
const MaxSpeedStreams = 64

// DefaultDNSServers 返回默认上游 DNS 列表的独立副本，供 Mihomo 与预检共用。
func DefaultDNSServers() []string {
	return []string{"223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8"}
}

// Load 从 YAML 文件读取配置并合并默认值
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件 %s 失败: %w", path, err)
	}
	cfg, err = LoadBytes(data)
	if err != nil {
		return nil, fmt.Errorf("解析配置文件 %s 失败: %w", path, err)
	}
	return cfg, nil
}

// LoadBytes 从已读取的 YAML 字节解析配置并合并默认值（供校验器复用同一次读盘结果）。
func LoadBytes(data []byte) (*Config, error) {
	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	applyLegacyAliases(cfg, data)
	cfg.Normalize()
	return cfg, nil
}

// legacyAliases 只用于识别「用户还在写旧键」，不参与主解析。
// 之所以要对同一份字节再解一次，是因为主结构体里已经没有 crash_log 字段，
// 宽松解析会把它静默忽略——那正是我们想避免的「设置凭空消失」。
// 字段用指针是为了区分「没写」与「写了 false/空串」：旧键只覆盖它显式写出的项，
// 其余保持 DefaultConfig 的默认值（否则只写一条 enabled 会把 capture_panic 等默认 true 冲成 false）。
type logsAlias struct {
	Enabled          *bool   `yaml:"enabled"`
	Dir              *string `yaml:"dir"`
	CapturePanic     *bool   `yaml:"capture_panic"`
	CaptureNodeError *bool   `yaml:"capture_node_error"`
}

type legacyAliases struct {
	Advanced struct {
		Logs     *logsAlias `yaml:"logs"`
		CrashLog *logsAlias `yaml:"crash_log"`
	} `yaml:"advanced"`
}

// applyLegacyAliases 兼容 advanced.crash_log → advanced.logs 的更名：
//   - 只写旧键：把旧键显式写出的字段覆盖到默认值之上，并置 LegacyLogKeyUsed 供调用方提示迁移；
//   - 新旧都写：以新键为准（不合并，避免半新半旧更难理解），但同样提示；
//   - 只写新键 / 都没写：什么都不做。
func applyLegacyAliases(cfg *Config, data []byte) {
	var alias legacyAliases
	if err := yaml.Unmarshal(data, &alias); err != nil {
		return // 主解析已成功，别名解析失败只可能是结构异常，忽略即可
	}
	legacy := alias.Advanced.CrashLog
	if legacy == nil {
		return
	}
	cfg.LegacyLogKeyUsed = true
	if alias.Advanced.Logs != nil {
		return
	}
	if legacy.Enabled != nil {
		cfg.Advanced.Logs.Enabled = *legacy.Enabled
	}
	if legacy.Dir != nil {
		cfg.Advanced.Logs.Dir = *legacy.Dir
	}
	if legacy.CapturePanic != nil {
		cfg.Advanced.Logs.CapturePanic = *legacy.CapturePanic
	}
	if legacy.CaptureNodeError != nil {
		cfg.Advanced.Logs.CaptureNodeError = *legacy.CaptureNodeError
	}
}

// Normalize 修正边界值
func (c *Config) Normalize() {
	if c.Network.Concurrent <= 0 {
		c.Network.Concurrent = 12
	}
	if c.Network.SpeedConcurrent <= 0 {
		c.Network.SpeedConcurrent = 4
	}
	// 单节点总预算：0 表示不限制（显式关闭），负值视为配置笔误同样关闭
	if c.Network.NodeTimeoutSec < 0 {
		c.Network.NodeTimeoutSec = 0
	}
	if c.Inputs.SubTimeoutSec <= 0 {
		c.Inputs.SubTimeoutSec = 25
	}
	if strings.TrimSpace(c.Inputs.SubUserAgent) == "" {
		c.Inputs.SubUserAgent = DefaultSubUserAgent
	}
	if trimmed := strings.TrimSpace(c.Latency.ProbeURL); trimmed == "" {
		c.Latency.ProbeURL = "https://cp.cloudflare.com/generate_204"
	} else {
		c.Latency.ProbeURL = trimmed
	}
	if trimmed := strings.TrimSpace(c.Latency.FallbackProbeURL); trimmed == "" {
		c.Latency.FallbackProbeURL = "https://www.gstatic.com/generate_204"
	} else {
		c.Latency.FallbackProbeURL = trimmed
	}
	if c.Latency.PingCount <= 0 {
		c.Latency.PingCount = 30
	}
	if c.Latency.TimeoutMS <= 0 {
		c.Latency.TimeoutMS = 5000
	}
	if c.SpeedTest.DownloadMB <= 0 {
		c.SpeedTest.DownloadMB = 20
	}
	if c.SpeedTest.TimeoutSec <= 0 {
		c.SpeedTest.TimeoutSec = 10
	}
	if c.SpeedTest.Streams <= 0 {
		c.SpeedTest.Streams = 1
	}
	if c.Unlock.Concurrent <= 0 {
		c.Unlock.Concurrent = 8
	}
	if c.Unlock.TimeoutSec <= 0 {
		c.Unlock.TimeoutSec = 10
	}
	if c.Unlock.Retries < 0 {
		c.Unlock.Retries = 0
	}
	if strings.TrimSpace(c.Unlock.IPApiURL) == "" {
		c.Unlock.IPApiURL = DefaultIPAPIURL
	}
	if strings.TrimSpace(c.Unlock.IPHTTPSURL) == "" {
		c.Unlock.IPHTTPSURL = DefaultIPHTTPSURL
	}
	if strings.TrimSpace(c.Output.CSVFile) == "" {
		c.Output.CSVFile = DefaultCSVFile
	}
	if c.Inputs.SourceNames == nil {
		c.Inputs.SourceNames = map[string]string{}
	}
	// 列表字段统一为非 nil 的空切片：随包 config.yaml 中留空的列表解析为 nil，
	// 而 DefaultConfig 给的是空切片，这里对齐后两者才能整体比对，调用方也不必区分 nil / 空。
	for _, list := range []*[]string{
		&c.Inputs.Subscriptions, &c.Inputs.LocalFiles, &c.Inputs.ManualNodes,
		&c.Network.DNSServers, &c.SpeedTest.FallbackURLs, &c.Unlock.Platforms,
	} {
		if *list == nil {
			*list = []string{}
		}
	}
	if c.Advanced.Retry.MaxAttempts <= 0 {
		c.Advanced.Retry.MaxAttempts = 2
	}
	if c.Advanced.Retry.MaxAttempts > 3 {
		c.Advanced.Retry.MaxAttempts = 3
	}
	if strings.TrimSpace(c.Advanced.Logs.Dir) == "" {
		c.Advanced.Logs.Dir = DefaultLogDir
	}
	if c.Advanced.DebugLogMaxPerNode <= 0 {
		c.Advanced.DebugLogMaxPerNode = 200
	}
	c.ApplyDebugBundle()
}

// ApplyDebugBundle 把 Advanced.Debug 展开成三个具体开关（幂等）。
// 命令行 -debug 与配置文件 advanced.debug 走同一个展开点，避免两处各写一遍后漂移。
func (c *Config) ApplyDebugBundle() {
	if !c.Advanced.Debug {
		return
	}
	c.Advanced.Logs.Enabled = true
	c.Advanced.Logs.CaptureNodeError = true
	c.Advanced.DebugKeepMihomoLogs = true
}

// CleanSplitSubdir 校验并归一化 output.split_subdir，只允许相对于 csv_file 所在目录的安全子目录。
// 空字符串表示与报表同目录；任何路径穿越、绝对路径、控制字符、非法字符或 Windows 保留设备名均返回错误。
func CleanSplitSubdir(raw string) (string, error) {
	d := strings.TrimSpace(raw)
	if d == "" {
		return "", nil
	}
	for _, r := range d {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("包含控制字符")
		}
	}
	if strings.ContainsAny(d, `*?"<>|:`) {
		return "", fmt.Errorf("包含非法字符")
	}
	if filepath.IsAbs(d) || strings.HasPrefix(d, "/") || strings.HasPrefix(d, `\`) {
		return "", fmt.Errorf("不能使用绝对路径")
	}
	trimmed := strings.TrimRight(d, `/\`)
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	parts := strings.Split(norm, "/")
	cleaned := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" {
			return "", fmt.Errorf("包含空路径段")
		}
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("不能包含 %q 路径段", seg)
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return "", fmt.Errorf("路径段 %q 不能以点号或空格结尾", seg)
		}
		if IsWindowsReservedName(seg) {
			return "", fmt.Errorf("路径段 %q 为 Windows 保留设备名", seg)
		}
		cleaned = append(cleaned, seg)
	}
	return filepath.FromSlash(strings.Join(cleaned, "/")), nil
}

// IsWindowsReservedName 判断路径段或文件名主干是否为 Windows 保留设备名
// （含扩展名及上标数字 ¹/²/³ 形式的 COM/LPT）。
func IsWindowsReservedName(seg string) bool {
	base := strings.ToUpper(strings.TrimRight(strings.SplitN(seg, ".", 2)[0], " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	var rest string
	switch {
	case strings.HasPrefix(base, "COM"):
		rest = base[3:]
	case strings.HasPrefix(base, "LPT"):
		rest = base[3:]
	default:
		return false
	}
	runes := []rune(rest)
	if len(runes) != 1 {
		return false
	}
	r := runes[0]
	return (r >= '1' && r <= '9') || r == '¹' || r == '²' || r == '³'
}
