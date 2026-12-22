package parser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/redact"
	"github.com/goccy/go-json"
	"github.com/goccy/go-yaml"
	"github.com/metacubex/mihomo/common/convert"
)

// NodeEntry 表示解析后的单条节点记录（保留解析后的顺序与槽位；
// 同一物理行粘连的完整 URI 会按顺序拆成多个记录）
type NodeEntry struct {
	Index      int            // 原始序号（从 1 开始）
	Source     string         // 节点来源（订阅URL / 文件路径 / manual）
	Name       string         // 节点原始名称
	Type       string         // 节点协议类型（如 vless, anytls, hysteria2, vmess, ss 等）
	Server     string         // 入口地址 host:port
	RawConfig  map[string]any // 供 Mihomo adapter.ParseProxy 使用的标准化配置
	ParseError string         // 若节点格式损坏无法构建配置，记录原因并保留该行输出
}

// SourceGroup 单个输入来源（一个订阅链接 / 一个本地文件 / 手动粘贴）解析出的节点集合。
// 组与组之间的顺序、组内节点的顺序都严格保持与配置中书写顺序一致。
type SourceGroup struct {
	Kind             string      // subscription / file / manual
	Source           string      // 订阅 URL、本地文件路径，或 "manual_nodes"
	Alias            string      // 输出文件名中使用的别名（为空则由 Source 推导）
	Entries          []NodeEntry // 该来源解析出的节点（顺序原样保留，绝不去重/过滤）
	Err              string      // 该来源整体解析失败时的原因（此时 Entries 为空）
	ProviderWarnings []string    // provider 部分失败，不影响已解析节点
}

// Label 返回该来源的展示名
func (g SourceGroup) Label() string {
	if strings.TrimSpace(g.Alias) != "" {
		return strings.TrimSpace(g.Alias)
	}
	switch g.Kind {
	case "manual":
		return "手动节点"
	case "file":
		return filepath.Base(g.Source)
	default:
		return g.Source
	}
}

// AliasFor 查 source_names 里的别名：先按原文精确匹配（与原行为一致），
// 未命中再忽略首尾空白与大小写重试 —— 手抄链接时最常犯的错就是这两处，
// 而键写错时别名会静默失效、日志目录与 CSV 退化成哈希名，很难看出原因。
// 只用于订阅链接：本地文件路径在类 Unix 系统上大小写不同就是不同的文件。
func AliasFor(names map[string]string, keys ...string) (string, bool) {
	if len(names) == 0 {
		return "", false
	}
	for _, k := range keys {
		if v, ok := names[k]; ok {
			return v, true
		}
	}
	for name, v := range names {
		name = strings.TrimSpace(name)
		for _, k := range keys {
			if strings.EqualFold(name, strings.TrimSpace(k)) {
				return v, true
			}
		}
	}
	return "", false
}

// AliasForPath 查本地文件来源的别名：只忽略键的首尾空白，不忽略大小写 ——
// 在类 Unix 系统上 Nodes.txt 与 nodes.txt 是两个不同的文件，忽略大小写会张冠李戴。
func AliasForPath(names map[string]string, path string) (string, bool) {
	if len(names) == 0 {
		return "", false
	}
	if v, ok := names[path]; ok {
		return v, true
	}
	for name, v := range names {
		if strings.TrimSpace(name) == path {
			return v, true
		}
	}
	return "", false
}

// ParseSources 按「每个订阅链接 / 每个本地文件 / 手动节点」分别解析，保留分组信息，
// 便于把每个来源单独导出为一份 CSV。返回的分组顺序与配置书写顺序一致。
func ParseSources(cfg config.InputsConfig) ([]SourceGroup, []string) {
	var groups []SourceGroup
	var warnings []string

	// 1. 远程订阅链接（有界并发拉取，按配置书写顺序写回分组与告警）
	type subTask struct {
		idx     int
		url     string
		trimmed string
		rawURL  string
	}
	var subTasks []subTask
	for _, rawURL := range cfg.Subscriptions {
		// Configured subscription URLs are complete values, not URLs extracted
		// from prose. Trailing punctuation can be part of the path or token.
		u := strings.TrimSpace(rawURL)
		if u == "" {
			continue
		}
		subTasks = append(subTasks, subTask{idx: len(subTasks), url: EnsureScheme(u), trimmed: u, rawURL: rawURL})
	}
	if len(subTasks) > 0 {
		subGroups := make([]SourceGroup, len(subTasks))
		subWarns := make([][]string, len(subTasks))
		subSem := make(chan struct{}, min(4, len(subTasks)))
		var subWG sync.WaitGroup
		for _, task := range subTasks {
			subSem <- struct{}{}
			subWG.Add(1)
			go func(t subTask) {
				defer subWG.Done()
				defer func() { <-subSem }()
				g := SourceGroup{Kind: "subscription", Source: t.url}
				if alias, ok := AliasFor(cfg.SourceNames, t.url, t.trimmed, t.rawURL); ok {
					g.Alias = alias
				}
				budget, cancel := newProviderBudget(cfg)
				defer cancel()
				var probe ProbeResult
				entries, err := loadFromRemoteURLStatus(t.url, cfg, budget.fetcher(cfg), &probe)
				g.ProviderWarnings = probe.ProviderWarnings
				for _, warning := range probe.ProviderWarnings {
					subWarns[t.idx] = append(subWarns[t.idx], fmt.Sprintf("订阅 %s: %s", redact.URL(t.url), warning))
				}
				if err != nil {
					g.Err = redact.Text(err.Error())
					// 不要给 URL 外包方括号/引号：main.go 打印前还会再跑一次 redact.Text，
					// 紧贴 URL 的标点会被 URL 正则一并匹配、再被 URL() 吃掉，导致后半句丢失。
					subWarns[t.idx] = append(subWarns[t.idx], fmt.Sprintf("订阅 %s 拉取/解析异常: %s", redact.URL(t.url), redact.Text(err.Error())))
					subGroups[t.idx] = g
					return
				}
				g.Entries = entries
				subGroups[t.idx] = g
			}(task)
		}
		subWG.Wait()
		groups = append(groups, subGroups...)
		for _, ws := range subWarns {
			warnings = append(warnings, ws...)
		}
	}

	// 2. 本地节点文件（每个文件一个分组）
	for _, path := range cfg.LocalFiles {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		g := SourceGroup{Kind: "file", Source: path}
		if alias, ok := AliasForPath(cfg.SourceNames, path); ok {
			g.Alias = alias
		}
		data, err := readLocalFileLimited(path, MaxSubscriptionBytes)
		if err != nil {
			g.Err = err.Error()
			warnings = append(warnings, fmt.Sprintf("读取本地文件 [%s] 失败: %v", path, err))
			groups = append(groups, g)
			continue
		}
		budget, cancel := newProviderBudget(cfg)
		entries, providerWarnings, err := parseContentWithWarnings(data, path, cfg.ExpandProviders, budget.fetcher(cfg))
		cancel()
		g.ProviderWarnings = providerWarnings
		for _, warning := range providerWarnings {
			warnings = append(warnings, fmt.Sprintf("本地文件 %s: %s", path, warning))
		}
		if err != nil {
			g.Err = err.Error()
			warnings = append(warnings, fmt.Sprintf("解析本地文件 [%s] 异常: %v", path, err))
			groups = append(groups, g)
			continue
		}
		g.Entries = entries
		groups = append(groups, g)
	}

	// 3. 配置文件中手动填写的单行节点（合并为一个分组）
	if joined := strings.Join(cfg.ManualNodes, "\n"); strings.TrimSpace(joined) != "" {
		g := SourceGroup{Kind: "manual", Source: "manual_nodes", Alias: cfg.SourceNames["manual_nodes"]}
		budget, cancel := newProviderBudget(cfg)
		entries, providerWarnings, err := parseContentWithWarnings([]byte(joined), "manual_nodes", cfg.ExpandProviders, budget.fetcher(cfg))
		cancel()
		g.ProviderWarnings = providerWarnings
		for _, warning := range providerWarnings {
			warnings = append(warnings, fmt.Sprintf("manual_nodes: %s", warning))
		}
		if err != nil {
			g.Err = err.Error()
			warnings = append(warnings, fmt.Sprintf("解析 manual_nodes 异常: %v", err))
		} else {
			g.Entries = entries
		}
		groups = append(groups, g)
	}

	// 统一编排 1..N 序号
	seq := 0
	for gi := range groups {
		for i := range groups[gi].Entries {
			seq++
			groups[gi].Entries[i].Index = seq
		}
	}
	return groups, warnings
}

func loadFromRemoteURL(subURL string, cfg config.InputsConfig, fetcher func(string) ([]byte, error)) ([]NodeEntry, error) {
	return loadFromRemoteURLStatus(subURL, cfg, fetcher, nil)
}

// loadFromRemoteURLStatus 为运行和在线校验共用相同的 UA/flag 回退策略。
// status 中记录最后一次尝试的 HTTP 状态和响应字节数（成功时即成功的那次）。
func loadFromRemoteURLStatus(subURL string, cfg config.InputsConfig, fetcher func(string) ([]byte, error), status *ProbeResult) ([]NodeEntry, error) {
	fetch := func(target, ua string) ([]byte, int, error) {
		var code int
		data, err := fetchWithPolicyStatus(target, ua, cfg.SubTimeoutSec, cfg.SubProxy, false, cfg.AllowPrivateHosts, &code)
		if status != nil {
			status.StatusCode, status.Bytes = code, len(data)
		}
		return data, code, err
	}
	uaCandidates := []string{
		cfg.SubUserAgent,
		config.DefaultSubUserAgent, // 与默认 UA 相同则会在下方 seenUA 去重，无副作用
		"v2rayN/7.16.2",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
	}

	seenUA := make(map[string]bool)
	var lastErr error
	var lastStatus, lastBytes int
	// 多 UA 轮换是为了兼容「按 UA 返回不同内容」的面板。用 SHA-256 哈希去重而非整份留存响应体，
	// 既避免大订阅（上限 64 MiB）双倍占内存，也能拦截 A→B→A 的重复内容与重复展开 proxy-providers。
	seenHashes := make(map[[32]byte]struct{}, len(uaCandidates)+1)
	var prevUA string
	var providerWarnings, lastProviderWarnings []string
	parse := func(data []byte) ([]NodeEntry, error) {
		entries, diagnostics, err := parseContentWithWarnings(data, subURL, cfg.ExpandProviders, fetcher)
		lastProviderWarnings = diagnostics
		for _, warning := range diagnostics {
			if !slices.Contains(providerWarnings, warning) {
				providerWarnings = append(providerWarnings, warning)
			}
		}
		return entries, err
	}
	defer func() {
		if status != nil {
			status.ProviderWarnings = providerWarnings
		}
	}()
	var invalidEntries []NodeEntry
	var invalidStatus, invalidBytes int
	tried := 0
	downloaded := 0
	totalBytes := 0
	// 换 UA 的字节预算：几十 MB 都解析不了就别再继续换 UA 了（UA 敏感面板的首个响应通常只有几百 KB）。
	const uaRetryByteBudget = 32 << 20

	for _, ua := range uaCandidates {
		ua = strings.TrimSpace(ua)
		if ua == "" || seenUA[ua] {
			continue
		}
		seenUA[ua] = true

		data, code, err := fetch(subURL, ua)
		tried++
		totalBytes += len(data)
		if err != nil {
			lastErr = err
			lastStatus, lastBytes = code, len(data)
			if isNonRetryableSubError(err) {
				if len(invalidEntries) > 0 {
					if status != nil {
						status.StatusCode, status.Bytes = invalidStatus, invalidBytes
					}
					return invalidEntries, nil
				}
				return nil, err
			}
			continue
		}
		downloaded++
		// 先于 ParseContentOrderPreserving 去重，避免重复展开 proxy-providers。
		// 重复只证明当前两个 UA 看到同一体，不能证明后续 UA 也会相同；
		// 尤其是 HTML/空/占位响应，必须继续尝试后面的 Chrome 等候选。
		sum := sha256.Sum256(data)
		if _, dup := seenHashes[sum]; dup {
			slog.Debug("订阅内容与此前 UA 完全一致，跳过重复解析并继续后续 UA", "previous_ua", prevUA)
			continue
		}
		seenHashes[sum] = struct{}{}
		prevUA = ua
		entries, parseErr := parse(data)
		if parseErr == nil && len(entries) > 0 {
			if valid, invalid := countValidEntries(entries); valid > 0 {
				providerWarnings = lastProviderWarnings
				return entries, nil
			} else {
				if invalidEntries == nil {
					invalidEntries = entries
					invalidStatus, invalidBytes = code, len(data)
				}
				lastErr = fmt.Errorf("未解析出任何有效节点（%d 行均解析失败）", invalid)
				lastStatus, lastBytes = code, len(data)
			}
		} else if parseErr != nil {
			lastErr = parseErr
			lastStatus, lastBytes = code, len(data)
		}
		if totalBytes >= uaRetryByteBudget {
			slog.Debug("已下载内容超过 UA 重试字节预算，停止换 UA", "total_bytes", totalBytes, "tried", tried)
			break
		}
	}

	// 若原始 URL 未带 flag=meta 且未解析出有效节点，尝试追加 flag=meta（兼容部分机场面板）
	if metaURL, ok := appendFlagMetaURL(subURL); ok {
		data, code, err := fetch(metaURL, config.DefaultSubUserAgent)
		tried++
		totalBytes += len(data)
		if err != nil {
			// The final fallback determines both pieces of the reported failure.
			lastErr = err
			lastStatus, lastBytes = code, len(data)
		} else {
			downloaded++
			// 兜底先只记「本次响应」的状态；如果它既没产出可用节点、也没给出新原因
			// （内容与前面 UA 重复 / 0 条 / 全部无效且 invalidEntries 已非空），
			// 下面会恢复此前更具体的原因，避免泛化成「未从订阅中解析到任何节点」。
			prevErr, prevStatus, prevBytes := lastErr, lastStatus, lastBytes
			lastErr = nil
			lastStatus, lastBytes = code, len(data)
			sum := sha256.Sum256(data)
			if _, dup := seenHashes[sum]; !dup {
				entries, parseErr := parse(data)
				if parseErr != nil {
					lastErr = parseErr
				} else if len(entries) > 0 {
					if valid, invalid := countValidEntries(entries); valid > 0 {
						providerWarnings = lastProviderWarnings
						return entries, nil
					} else {
						if invalidEntries == nil {
							invalidEntries = entries
							invalidStatus, invalidBytes = code, len(data)
						}
						lastErr = fmt.Errorf("未解析出任何有效节点（%d 行均解析失败）", invalid)
					}
				}
			}
			if lastErr == nil {
				lastErr, lastStatus, lastBytes = prevErr, prevStatus, prevBytes
			}
		}
	}

	// 严格 1:1 模式：若所有回退都只解析出无效占位行，运行时仍保留这些占位行供 CSV 展示；
	// -validate -online 会在 ProbeSubscription 中据此报失败。
	if len(invalidEntries) > 0 {
		if status != nil {
			status.StatusCode, status.Bytes = invalidStatus, invalidBytes
		}
		return invalidEntries, nil
	}

	if lastErr != nil {
		if status != nil {
			status.StatusCode, status.Bytes = lastStatus, lastBytes
		}
		// 没有任何成功响应时（DNS/拨号/HTTP 失败），别在后面拼「下载了 0.0 MB」这种废话。
		if downloaded == 0 {
			return nil, lastErr
		}
		return nil, fmt.Errorf("%w（已用 %d 个 UA 尝试、共下载 %.1f MB 仍无法解析）", lastErr, tried, float64(totalBytes)/(1<<20))
	}
	return nil, fmt.Errorf("未从订阅中解析到任何节点")
}

func countValidEntries(entries []NodeEntry) (valid, invalid int) {
	for _, e := range entries {
		if e.ParseError == "" && e.RawConfig != nil {
			valid++
		} else {
			invalid++
		}
	}
	return valid, invalid
}

// isNonRetryableSubError 识别换 UA 或追加 flag=meta 也不可能恢复的确定性错误：
// 404/410/非法协议、永久性 DNS 错误（非超时/临时）、SSRF/内网拦截、前置代理配置错误与 HTTPS 降级重定向。
// 401/403/400/429/5xx/超时仍保留回退，兼容按 UA 放行的机场面板。
func isNonRetryableSubError(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && !dnsErr.Temporary() && !dnsErr.Timeout() {
		return true
	}
	var ce *proxyConnectStatusError
	if errors.As(err, &ce) {
		return !(ce.statusCode == http.StatusRequestTimeout || ce.statusCode == http.StatusTooManyRequests || ce.statusCode >= 500)
	}
	msg := err.Error()
	if msg == "HTTP 状态码 404" || msg == "HTTP 状态码 410" || msg == "仅支持 HTTP(S) 订阅地址" {
		return true
	}
	for _, marker := range []string{
		"解析到内网/保留地址",
		"含非公网 IP",
		"不支持前置代理",
		"sub_proxy ",
		"禁止从 HTTPS 降级到 HTTP",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// MaxSubscriptionBytes 限制远程订阅与本地节点文件的最大读取字节数，防止异常大文件耗尽内存。
const MaxSubscriptionBytes = 64 * 1024 * 1024

func readLocalFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, statErr := f.Stat(); statErr == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("仅支持读取普通文件")
		}
		if info.Size() > maxBytes {
			return nil, fmt.Errorf("本地文件超过 %d MiB 上限", maxBytes>>20)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("本地文件超过 %d MiB 上限", maxBytes>>20)
	}
	return data, nil
}

func appendFlagMetaURL(subURL string) (string, bool) {
	baseURL, frag, hasFrag := strings.Cut(subURL, "#")
	if _, queryStr, hasQ := strings.Cut(baseURL, "?"); hasQ {
		if vals, err := url.ParseQuery(queryStr); err == nil {
			if _, exists := vals["flag"]; exists {
				return "", false
			}
		} else {
			for pair := range strings.SplitSeq(queryStr, "&") {
				k, _, _ := strings.Cut(pair, "=")
				if k == "flag" {
					return "", false
				}
			}
		}
	}
	sep := "?"
	if strings.Contains(baseURL, "?") {
		sep = "&"
	}
	metaURL := baseURL + sep + "flag=meta"
	if hasFrag {
		metaURL += "#" + frag
	}
	return metaURL, true
}

const (
	maxProviderRequests   = 32
	maxProviderTotalBytes = 64 << 20
)

type providerBudget struct {
	mu         sync.Mutex
	timeout    time.Duration
	ctx        context.Context
	cancel     context.CancelFunc
	reqs       atomic.Int64
	totalBytes atomic.Int64
}

func providerBudgetDuration(timeoutSec int) time.Duration {
	if timeoutSec <= 0 {
		timeoutSec = 25
	} else if timeoutSec > 45 {
		timeoutSec = 45
	}
	sec := max(timeoutSec*2, 30)
	return time.Duration(sec) * time.Second
}

func newProviderBudget(cfg config.InputsConfig) (*providerBudget, context.CancelFunc) {
	b := &providerBudget{timeout: providerBudgetDuration(cfg.SubTimeoutSec)}
	cancel := func() {
		b.mu.Lock()
		c := b.cancel
		b.cancel = nil
		b.mu.Unlock()
		if c != nil {
			c()
		}
	}
	return b, cancel
}

func (b *providerBudget) ensureCtx() context.Context {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx == nil {
		b.ctx, b.cancel = context.WithTimeout(context.Background(), b.timeout)
	}
	return b.ctx
}

type providerBudgetReader struct {
	r     io.Reader
	total *atomic.Int64
	limit int64
}

func (br *providerBudgetReader) Read(p []byte) (int, error) {
	n, err := br.r.Read(p)
	if n > 0 {
		if br.total.Add(int64(n)) > br.limit {
			return n, fmt.Errorf("provider 累计字节超过单来源上限（%d MiB）", br.limit>>20)
		}
	}
	return n, err
}

func (b *providerBudget) fetcher(cfg config.InputsConfig) func(string) ([]byte, error) {
	return func(providerURL string) ([]byte, error) {
		ctx := b.ensureCtx()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("provider 展开总超时预算已耗尽")
		}
		if b.reqs.Add(1) > maxProviderRequests {
			return nil, fmt.Errorf("provider 请求数超过单来源上限（%d）", maxProviderRequests)
		}
		if b.totalBytes.Load() >= maxProviderTotalBytes {
			return nil, fmt.Errorf("provider 累计字节超过单来源上限（%d MiB）", maxProviderTotalBytes>>20)
		}
		return fetchProviderWithBudget(ctx, providerURL, cfg, &b.totalBytes, maxProviderTotalBytes)
	}
}

func fetchProviderWithContext(parentCtx context.Context, subURL string, cfg config.InputsConfig) ([]byte, error) {
	return fetchProviderWithBudget(parentCtx, subURL, cfg, nil, 0)
}

func fetchProviderWithBudget(parentCtx context.Context, subURL string, cfg config.InputsConfig, totalBytes *atomic.Int64, byteLimit int64) ([]byte, error) {
	if strings.TrimSpace(cfg.SubProxy) != "" {
		return nil, fmt.Errorf("自动展开 provider 不支持前置代理：无法验证最终拨号地址")
	}
	return fetchWithPolicyBudget(parentCtx, subURL, cfg.SubUserAgent, cfg.SubTimeoutSec, "", true, true, nil, totalBytes, byteLimit)
}

// ProbeResult 在线校验单个订阅（-validate -online）的结果
type ProbeResult struct {
	URL              string
	StatusCode       int
	Bytes            int
	Nodes            int
	ValidNodes       int
	InvalidNodes     int
	Err              error
	ProviderWarnings []string
}

// ProbeSubscription 按运行时策略拉取并解析订阅，返回最后一次尝试的 HTTP 状态码 / 字节数 / 节点数。
// 与正常流程共用同一套拉取策略（超时、前置代理、UA、内网防护），所以它的结论就是运行时会看到的结果。
func ProbeSubscription(subURL string, cfg config.InputsConfig) ProbeResult {
	u := EnsureScheme(strings.TrimSpace(subURL))
	res := ProbeResult{URL: u}
	budget, cancel := newProviderBudget(cfg)
	defer cancel()
	entries, err := loadFromRemoteURLStatus(u, cfg, budget.fetcher(cfg), &res)
	res.Nodes, res.Err = len(entries), err
	res.ValidNodes, res.InvalidNodes = countValidEntries(entries)
	if res.Err == nil && res.Nodes > 0 && res.ValidNodes == 0 {
		res.Err = fmt.Errorf("仅解析出 %d 条无效占位行，无可用节点", res.InvalidNodes)
	}
	return res
}

// fetchWithPolicyStatus 是唯一的订阅拉取入口；statusOut 非 nil 时回填 HTTP 状态码（-validate -online 用）。
// provider 为 true 时走「只许公网」的拨号策略（自动展开的 proxy-provider 永远不允许指内网）；
// 用户订阅则走 dialSubscriptionTarget——默认放行回环、拒绝私网/保留段，allowPrivate 可关闭该限制。
func fetchWithPolicyStatus(subURL, ua string, timeoutSec int, proxyStr string, provider, allowPrivate bool, statusOut *int) ([]byte, error) {
	return fetchWithPolicyContext(context.Background(), subURL, ua, timeoutSec, proxyStr, provider, allowPrivate, statusOut)
}

func fetchWithPolicyContext(parentCtx context.Context, subURL, ua string, timeoutSec int, proxyStr string, provider, allowPrivate bool, statusOut *int) ([]byte, error) {
	return fetchWithPolicyBudget(parentCtx, subURL, ua, timeoutSec, proxyStr, provider, allowPrivate, statusOut, nil, 0)
}

func fetchWithPolicyBudget(parentCtx context.Context, subURL, ua string, timeoutSec int, proxyStr string, provider, allowPrivate bool, statusOut *int, totalBytes *atomic.Int64, byteLimit int64) ([]byte, error) {
	if err := validateFetchURL(subURL); err != nil {
		return nil, err
	}
	if timeoutSec <= 0 {
		timeoutSec = 25
	} else if timeoutSec > config.MaxNodeTimeoutSec {
		timeoutSec = config.MaxNodeTimeoutSec
	}
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	var roundTripper http.RoundTripper = transport
	if provider {
		if strings.TrimSpace(proxyStr) != "" {
			return nil, fmt.Errorf("自动展开 provider 不支持前置代理：无法验证最终拨号地址")
		}
		transport.DialContext = dialPublicProvider
	} else if strings.TrimSpace(proxyStr) != "" {
		pURL, err := parseSubscriptionProxy(proxyStr)
		if err != nil {
			return nil, err
		}
		if allowPrivate {
			// Explicit opt-out: proxy resolves the destination as before.
			transport.Proxy = http.ProxyURL(pURL)
		} else {
			roundTripper = &pinnedSubscriptionProxy{proxy: pURL, lookup: net.DefaultResolver.LookupNetIP}
		}
	} else {
		transport.DialContext = dialSubscriptionTarget(allowPrivate)
	}

	client := &http.Client{
		Timeout:       time.Duration(timeoutSec) * time.Second,
		Transport:     roundTripper,
		CheckRedirect: checkSubscriptionRedirect,
	}

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if statusOut != nil {
		*statusOut = resp.StatusCode
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP 状态码 %d", resp.StatusCode)
	}

	// 限制最大 64MB 防止异常响应耗尽内存；provider 展开时边读边扣共享预算。
	var reader io.Reader = io.LimitReader(resp.Body, MaxSubscriptionBytes+1)
	if totalBytes != nil && byteLimit > 0 {
		reader = &providerBudgetReader{r: reader, total: totalBytes, limit: byteLimit}
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSubscriptionBytes {
		return nil, fmt.Errorf("订阅内容超过 64 MiB 上限")
	}
	return data, nil
}

func checkSubscriptionRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("订阅重定向次数过多")
	}
	if err := validateFetchURL(req.URL.String()); err != nil {
		return err
	}
	if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("订阅重定向禁止从 HTTPS 降级到 HTTP")
	}
	// 剥离 Referer，防止带 token 的订阅地址通过重定向泄露给目标站或 CDN。
	req.Header.Del("Referer")
	return nil
}

func validateFetchURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("仅支持 HTTP(S) 订阅地址")
	}
	return nil
}

// Reserved, documentation, benchmarking and transition networks that
// IsGlobalUnicast alone does not reject. Keep this list conservative: a
// subscription/provider fetch must never be used as a SSRF or privacy bypass.
// In particular, fec0::/10 (deprecated site-local) is still reported as global
// unicast by net/netip and must be listed explicitly.
var subscriptionBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func isPublicProviderIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, prefix := range subscriptionBlockedPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
func dialPublicProvider(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("provider 地址无可用 IP")
	}
	for _, ip := range ips {
		if !isPublicProviderIP(ip) {
			return nil, fmt.Errorf("provider 地址含非公网 IP，已拒绝")
		}
	}
	var dialer net.Dialer
	var last error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// isPublicOrLoopbackIP 判断订阅目标地址是否允许拨号：公网地址，或本机回环（127.0.0.1 / ::1）。
// 回环放行是为了兼容「订阅就放在本机面板上」（如 http://127.0.0.1:9090/sub），
// 回环允许访问本机服务，必须信任用户输入的订阅；链路本地、私网等地址默认拒绝。
func isPublicOrLoopbackIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && (ip.IsLoopback() || isPublicProviderIP(ip))
}

// dialSubscriptionTarget 返回用户订阅拉取用的拨号函数。allowPrivate 为 true 时退化为直连拨号
// （订阅确实放在局域网设备上的场景）；否则在拨号层做内网拦截——放在 dial 层而不是只查字符串，
// 才能同时覆盖 DNS 解析结果、域名重绑定和每一跳重定向。
func dialSubscriptionTarget(allowPrivate bool) func(ctx context.Context, network, address string) (net.Conn, error) {
	if allowPrivate {
		var d net.Dialer
		return d.DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("订阅地址无可用 IP")
		}
		for _, ip := range ips {
			if !isPublicOrLoopbackIP(ip) {
				return nil, fmt.Errorf("订阅地址 %s 解析到内网/保留地址 %s，已拒绝拉取（订阅确实在内网时可在配置里设 inputs.allow_private_hosts: true）", host, ip.Unmap().String())
			}
		}
		var dialer net.Dialer
		var last error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
}

// ParseContentOrderPreserving 解析任意格式的订阅或本地文件内容，严格保持节点顺序与原始数量（绝不静默去重）
func ParseContentOrderPreserving(raw []byte, source string, expandProviders bool, fetcher func(string) ([]byte, error)) ([]NodeEntry, error) {
	entries, warnings, err := parseContentWithWarnings(raw, source, expandProviders, fetcher)
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "[警告] %s\n", warning)
	}
	return entries, err
}

// parseContentWithWarnings 保留有效节点，同时把 provider 警告交给调用方统一展示。
func parseContentWithWarnings(raw []byte, source string, expandProviders bool, fetcher func(string) ([]byte, error)) ([]NodeEntry, []string, error) {
	var warnings []string
	entries, err := parseContentOrderPreserving(raw, source, expandProviders, fetcher, &warnings)
	return entries, warnings, err
}

func parseContentOrderPreserving(raw []byte, source string, expandProviders bool, fetcher func(string) ([]byte, error), warnings *[]string) ([]NodeEntry, error) {
	if warnings == nil {
		warnings = &[]string{}
	}
	// 编码自适应：剥离 BOM，并把 UTF-16 / GB18030（含 GBK）内容转为 UTF-8；不自动识别 Big5。
	data := decodeText(raw)
	data = normalizeLineEndings(data)
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, nil
	}

	// 0. 检查整段 ssd:// (ShadowsocksD) 订阅格式
	if len(data) >= 6 && strings.EqualFold(string(data[:6]), "ssd://") && !bytes.Contains(data, []byte("\n")) {
		if ssdNodes := parseSSDURI(string(data), source); len(ssdNodes) > 0 {
			return ssdNodes, nil
		}
	}

	// 1. 自动剥离最多 3 层整体 Base64 编码
	unwrapped := unwrapBase64Layers(data, 3)
	if len(unwrapped) != len(data) || !bytes.Equal(unwrapped, data) {
		data = normalizeLineEndings(unwrapped)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	data = bytes.TrimSpace(data)

	if len(data) >= 6 && strings.EqualFold(string(data[:6]), "ssd://") && !bytes.Contains(data, []byte("\n")) {
		if ssdNodes := parseSSDURI(string(data), source); len(ssdNodes) > 0 {
			return ssdNodes, nil
		}
	}

	// 2. 尝试带注释的 Sing-Box / Xray JSON 配置
	if sbNodes := ParseSingBoxWithMetadata(data); len(sbNodes) > 0 {
		return mapsToEntries(sbNodes, source), nil
	}

	// 3. 尝试结构化 YAML / JSON（Clash YAML、Sing-Box JSON、Xray JSON、SIP008 JSON 等）
	var generic any
	providersExpanded := false
	if looksStructured(data) && safeYAMLUnmarshal(data, &generic) == nil {
		switch val := generic.(type) {
		case map[string]any:
			var entries []NodeEntry
			var providerURLs []string
			var providersFirst bool
			if _, ok := val["proxy-providers"]; ok && expandProviders && fetcher != nil {
				providersExpanded = true
				providerURLs, providersFirst = orderedClashProviderURLs(data, val)
			}
			if providersFirst {
				entries = append(entries, expandClashProviders(providerURLs, fetcher, warnings)...)
			}

			// 3a. Clash / Mihomo / Stash 格式: proxies: [...]
			if proxies, ok := val["proxies"].([]any); ok {
				entries = append(entries, parseClashProxySliceOrderPreserving(proxies, source)...)
			}

			// 3b. Clash proxy-providers 自动展开（有界并发拉取，按文档顺序拼接）
			if providersExpanded && !providersFirst {
				entries = append(entries, expandClashProviders(providerURLs, fetcher, warnings)...)
			}
			if len(entries) > 0 {
				return entries, nil
			}

			// 3c. SIP008 Shadowsocks 标准 JSON 格式: {"servers": [...]}
			if servers, ok := val["servers"].([]any); ok {
				if sipEntries := parseSIP008Servers(servers, source); len(sipEntries) > 0 {
					return sipEntries, nil
				}
			}

			// 3d. Sing-Box / Xray outbounds & endpoints
			var sbNodes []map[string]any
			if outbounds, ok := val["outbounds"].([]any); ok {
				if isXrayOutbounds(outbounds) {
					return mapsToEntries(ConvertXrayOutbounds(outbounds), source), nil
				}
				sbNodes = ConvertSingBoxOutbounds(outbounds)
			}
			if endpoints, ok := val["endpoints"].([]any); ok {
				sbNodes = append(sbNodes, ConvertSingBoxOutbounds(endpoints)...)
			}
			if len(sbNodes) > 0 {
				return mapsToEntries(sbNodes, source), nil
			}

			// 3e. 单条 Xray Outbound JSON 对象
			if _, hasProto := val["protocol"]; hasProto {
				if node := convertXrayOutbound(val); node != nil {
					return mapsToEntries([]map[string]any{node}, source), nil
				}
			}

			// 3f. 单条 Sing-Box / Clash 节点 YAML/JSON 对象（含 type 与 server）
			if _, hasType := val["type"]; hasType {
				if _, hasSrv := val["server"]; hasSrv {
					if isSingBoxOutboundObj(val) {
						return mapsToEntries(ConvertSingBoxOutbounds([]any{val}), source), nil
					}
					return parseClashProxySliceOrderPreserving([]any{val}, source), nil
				}
			}

			// 3g. 非标准协议字典 {"vless": [...], "hysteria2": [...]}
			if protoNodes := ConvertProtocolMap(val); len(protoNodes) > 0 {
				return mapsToEntries(protoNodes, source), nil
			}

		case []any:
			if len(val) == 0 {
				return nil, nil
			}
			var entries []NodeEntry
			for i, item := range val {
				switch v := item.(type) {
				case string:
					parsed, _ := parseLinesOrderPreserving([]byte(v), source)
					if len(parsed) == 0 {
						parsed = []NodeEntry{{Source: source, Name: fmt.Sprintf("未命名节点-%d", i+1), Type: "unknown", ParseError: "节点配置格式不合法"}}
					}
					entries = append(entries, parsed...)
				case map[string]any:
					if _, ok := v["type"]; ok {
						if isSingBoxOutboundObj(v) {
							entries = append(entries, mapsToEntries(convertSingBoxOutboundsAt([]any{v}, i), source)...)
						} else {
							entries = append(entries, parseClashProxySliceAt([]any{v}, source, i)...)
						}
						continue
					}
					if _, ok := v["protocol"]; ok {
						entries = append(entries, mapsToEntries(convertXrayOutboundsAt([]any{v}, i), source)...)
						continue
					}
					if _, hasPort := v["server_port"]; hasPort {
						if _, hasMethod := v["method"]; hasMethod {
							entries = append(entries, parseSIP008ServersAt([]any{v}, source, i)...)
							continue
						}
					}
					if nodes := ConvertGeneralJSONArray([]any{v}); len(nodes) > 0 {
						entries = append(entries, mapsToEntries(nodes, source)...)
						continue
					}
					entries = append(entries, NodeEntry{Source: source, Name: fmt.Sprintf("未命名节点-%d", i+1), Type: "unknown", ParseError: "节点配置格式不合法"})
				default:
					entries = append(entries, NodeEntry{Source: source, Name: fmt.Sprintf("未命名节点-%d", i+1), Type: "unknown", ParseError: "节点配置格式不合法"})
				}
			}
			return entries, nil
		}
	}

	// 4. 混合内容：顶级 proxies: 块与块外分享链接交错（例如订阅里同时贴了 Clash 片段和 v2ray 链接，
	//    或文件尾部混进一批 ss:// 链接导致整份内容不再是合法 YAML）。
	//    严格按文档顺序分段解析，块内节点与块外链接都不丢。
	if hasTopLevelProxies(data) || (expandProviders && fetcher != nil && hasTopLevelProviders(data)) {
		if mixed := parseMixedProxiesAndLinks(data, source, expandProviders && !providersExpanded, fetcher, warnings); len(mixed) > 0 {
			return mixed, nil
		}
	}

	// 5. 行级混合解析（严格逐行保序，兼容：V2Ray/AnyTLS/Hy2/SS/SSR/WG/SSD 分享链接、Surfboard/Surge/Loon [Proxy]、QuanX [server_local]、单行 YAML Flow、单行 Xray JSON、内联 Base64 块）
	entries, err := parseLinesOrderPreserving(data, source)
	if err == nil && len(entries) > 0 {
		return entries, nil
	}

	// 6. 最终兜底：从 HTML / Markdown 富文本中正则提取代理链接
	if fb := FallbackExtractV2Ray(data); len(fb) > 0 {
		return mapsToEntries(fb, source), nil
	}

	return nil, fmt.Errorf("未能识别订阅内容格式")
}

// A comment or scalar mentioning proxies: is not a top-level proxies block.
func hasTopLevelProxies(data []byte) bool {
	return hasTopLevelClashBlock(data, "proxies")
}

func hasTopLevelProviders(data []byte) bool {
	return hasTopLevelClashBlock(data, "proxy-providers")
}

func hasTopLevelClashBlock(data []byte, key string) bool {
	found := false
	forEachLine(data, func(line []byte) bool {
		if got, _ := clashMixedBlockKey(line); got == key {
			found = true
			return false
		}
		return true
	})
	return found
}

func clashMixedBlockKey(line []byte) (key string, rest []byte) {
	for _, candidate := range []string{"proxies", "proxy-providers"} {
		for _, prefix := range []string{candidate + ":", `"` + candidate + `":`, `'` + candidate + `':`} {
			if bytes.HasPrefix(line, []byte(prefix)) {
				return candidate, bytes.TrimSpace(line[len(prefix):])
			}
		}
	}
	return "", nil
}

func expandClashProviders(urls []string, fetcher func(string) ([]byte, error), warnings *[]string) []NodeEntry {
	if len(urls) > maxProviderRequests {
		*warnings = append(*warnings, fmt.Sprintf("订阅包含 %d 个 provider，超出单来源上限 %d，按文档顺序仅展开前 %d 个", len(urls), maxProviderRequests, maxProviderRequests))
		urls = urls[:maxProviderRequests]
	}
	if len(urls) == 0 {
		return nil
	}
	type provResult struct {
		entries []NodeEntry
		warn    string
	}
	results := make([]provResult, len(urls))
	sem := make(chan struct{}, min(4, len(urls)))
	var wg sync.WaitGroup
	for i, provURL := range urls {
		wg.Add(1)
		go func(idx int, u string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			data, err := fetcher(u)
			if err != nil {
				results[idx].warn = fmt.Sprintf("provider %s 拉取失败: %s", redact.URL(u), redact.Text(err.Error()))
				return
			}
			entries, err := parseContentOrderPreserving(data, u, false, nil, nil)
			if err != nil {
				results[idx].warn = fmt.Sprintf("provider %s 解析失败: %s", redact.URL(u), redact.Text(err.Error()))
				return
			}
			if len(entries) == 0 {
				results[idx].warn = fmt.Sprintf("provider %s 解析失败: 未解析到任何节点", redact.URL(u))
			} else if valid, invalid := countValidEntries(entries); valid == 0 {
				results[idx].warn = fmt.Sprintf("provider %s 解析失败: %d 条节点均无效", redact.URL(u), invalid)
			}
			results[idx].entries = entries
		}(i, provURL)
	}
	wg.Wait()
	var entries []NodeEntry
	for _, res := range results {
		if res.warn != "" {
			*warnings = append(*warnings, res.warn)
		}
		entries = append(entries, res.entries...)
	}
	return entries
}

// parseMixedProxiesAndLinks 按文档顺序解析「Clash proxies: / proxy-providers: 块 + 块外分享链接」交错混排的内容。
// 典型场景：订阅尾部混入若干 ss:// / vless:// 链接导致整份 YAML 不再合法，
// 旧逻辑只抽取 proxies: 块并直接 return，块外链接被静默丢弃。这里逐段解析，任一方向都不丢行。
func parseMixedProxiesAndLinks(data []byte, source string, expandProviders bool, fetcher func(string) ([]byte, error), diagnostics ...*[]string) []NodeEntry {
	var out []NodeEntry
	var block, plain bytes.Buffer
	var warnings []string
	if len(diagnostics) > 0 && diagnostics[0] != nil {
		warnings = *diagnostics[0]
		defer func() { *diagnostics[0] = warnings }()
	}
	blockKind := ""
	blockItemIndent := -1
	blockHasStructuredItem := false

	flushBlock := func() {
		if block.Len() > 0 {
			raw := block.Bytes()
			if blockKind == "proxy-providers" {
				if expandProviders && fetcher != nil {
					var root map[string]any
					if err := safeYAMLUnmarshal(raw, &root); err != nil {
						warnings = append(warnings, fmt.Sprintf("proxy-providers 块解析失败: %s", redact.Text(err.Error())))
					} else {
						urls, _ := orderedClashProviderURLs(raw, root)
						out = append(out, expandClashProviders(urls, fetcher, &warnings)...)
					}
				}
			} else {
				var parsed struct {
					Proxies []any `yaml:"proxies"`
				}
				if err := safeYAMLUnmarshal(raw, &parsed); err == nil && parsed.Proxies != nil {
					// 与结构化 YAML 走同一条路径，保留损坏节点及其原始位置。
					out = append(out, parseClashProxySliceOrderPreserving(parsed.Proxies, source)...)
				} else if entries := parseBrokenClashProxyBlock(raw, source); len(entries) > 0 {
					// Whole-block YAML failed. Recover each top-level list item
					// independently instead of treating YAML fields such as
					// "port: 8388" as bare host:port subscription lines.
					out = append(out, entries...)
				}
			}
			block.Reset()
		}
		blockKind = ""
		blockItemIndent = -1
		blockHasStructuredItem = false
	}

	flushPlain := func() {
		if plain.Len() == 0 {
			return
		}
		raw := plain.Bytes()
		plain.Reset()
		// 纯配置文件（只有 port/mode 等标量键）不应被当成节点；含分享链接、INI 段、单行对象或键值代理行时解析。
		if !bytes.Contains(raw, []byte("://")) && !bytes.Contains(raw, []byte("[")) &&
			!bytes.Contains(raw, []byte("{")) && !bytes.Contains(raw, []byte("=")) {
			return
		}
		entries, err := parseLinesOrderPreserving(raw, source)
		if err != nil {
			return
		}
		for _, e := range entries {
			// 裸 host:port 之类非链接残留不属于混排订阅的有效行，避免产生噪音行
			if e.Type == "unknown" && e.ParseError == "缺少代理协议" {
				continue
			}
			out = append(out, e)
		}
	}

	forEachLine(data, func(line []byte) bool {
		trim := bytes.TrimSpace(line)
		if key, rest := clashMixedBlockKey(line); key != "" {
			flushPlain()
			flushBlock()
			blockKind = key
			blockItemIndent = -1
			blockHasStructuredItem = false
			block.Write(line)
			block.WriteByte('\n')
			// 流式写法 proxies: [...] / proxy-providers: {...} 单行即完整块。
			if len(rest) > 0 && ((key == "proxies" && rest[0] == '[') || (key == "proxy-providers" && rest[0] == '{')) {
				flushBlock()
			}
			return true
		}
		if blockKind != "" {
			indent := 0
			for indent < len(line) && (line[indent] == ' ' || line[indent] == '\t') {
				indent++
			}
			isList := bytes.Equal(trim, []byte("-")) || bytes.HasPrefix(trim, []byte("- "))
			isURIListItem := false
			if isList {
				content := bytes.TrimSpace(bytes.TrimPrefix(trim, []byte("-")))
				if idx := bytes.Index(content, []byte("://")); idx > 0 {
					isURIListItem = isValidSchemePrefix(string(content[:idx]))
				}
			}

			shouldFlush := false
			if blockKind == "proxy-providers" {
				if len(trim) > 0 && trim[0] != '#' {
					if indent == 0 {
						shouldFlush = true
					} else if blockItemIndent < 0 {
						blockItemIndent = indent
					} else if indent <= blockItemIndent {
						if idx := bytes.Index(trim, []byte("://")); idx > 0 && isValidSchemePrefix(string(trim[:idx])) {
							shouldFlush = true
						}
					}
				}
				if !shouldFlush {
					block.Write(line)
					block.WriteByte('\n')
					return true
				}
				flushBlock()
				plain.Write(line)
				plain.WriteByte('\n')
				return true
			}
			switch {
			case len(trim) == 0 || trim[0] == '#':
				// Blank and comment lines do not change the indentation of the
				// surrounding YAML block. A following dedented list item will
				// still flush it below.
			case blockItemIndent < 0 && isList:
				blockItemIndent = indent
				if !isURIListItem {
					blockHasStructuredItem = true
				}
			case blockItemIndent < 0 && indent == 0:
				// A top-level scalar/key after an empty proxies block belongs
				// to the plain mixed-content stream.
				shouldFlush = true
			case blockItemIndent >= 0 && indent < blockItemIndent:
				// In particular, a column-0 Markdown '- ss://...' after an
				// indented proxies item is not another YAML list item.
				shouldFlush = true
			case blockItemIndent >= 0 && indent == blockItemIndent && !isList:
				shouldFlush = true
			case blockItemIndent >= 0 && indent == blockItemIndent && isURIListItem && blockHasStructuredItem:
				// Also handle an unindented proxies list followed by Markdown
				// links, where indentation alone cannot distinguish the rows.
				shouldFlush = true
			}
			if !shouldFlush {
				block.Write(line)
				block.WriteByte('\n')
				return true
			}
			flushBlock()
		}
		plain.Write(line)
		plain.WriteByte('\n')
		return true
	})
	flushBlock()
	flushPlain()
	return out
}

// parseBrokenClashProxyBlock recovers top-level list items when one malformed
// item makes the complete proxies YAML document unparsable. Each item is still
// decoded as YAML; only items which cannot be decoded become error placeholders.
func parseBrokenClashProxyBlock(raw []byte, source string) []NodeEntry {
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	itemIndent := -1
	var starts []int
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if trim != "-" && !strings.HasPrefix(trim, "- ") {
			continue
		}
		if itemIndent < 0 {
			itemIndent = indent
		}
		if indent == itemIndent {
			starts = append(starts, i)
		}
	}
	if len(starts) == 0 {
		return nil
	}

	out := make([]NodeEntry, 0, len(starts))
	for itemIdx, start := range starts {
		end := len(lines)
		if itemIdx+1 < len(starts) {
			end = starts[itemIdx+1]
		}
		itemLines := lines[start:end]
		itemRaw := []byte("proxies:\n" + strings.Join(itemLines, "\n") + "\n")
		var parsed struct {
			Proxies []any `yaml:"proxies"`
		}
		if err := safeYAMLUnmarshal(itemRaw, &parsed); err == nil && len(parsed.Proxies) == 1 {
			out = append(out, parseClashProxySliceAt(parsed.Proxies, source, itemIdx)...)
			continue
		}

		name := clashBlockItemField(itemLines, itemIndent, "name")
		typ := strings.ToLower(clashBlockItemField(itemLines, itemIndent, "type"))
		if _, policy := nonProxyTypes[typ]; policy {
			continue
		}
		if name == "" {
			name = fmt.Sprintf("未命名节点-%d", itemIdx+1)
		}
		if typ == "" {
			typ = "unknown"
		}
		server := clashBlockItemField(itemLines, itemIndent, "server")
		port := clashBlockItemField(itemLines, itemIndent, "port")
		out = append(out, NodeEntry{
			Source:     source,
			Name:       name,
			Type:       typ,
			Server:     formatHostPort(server, port),
			ParseError: "节点配置格式不合法",
		})
	}
	return out
}

// clashBlockItemField reads a direct field from one recovered list item. The
// first line may start with the YAML list marker; later direct fields are one
// indentation level deeper than the list marker.
func clashBlockItemField(lines []string, itemIndent int, key string) string {
	prefix := key + ":"
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if i == 0 {
			if trim == "-" {
				continue
			}
			trim = strings.TrimSpace(strings.TrimPrefix(trim, "-"))
		} else {
			indent := len(line) - len(strings.TrimLeft(line, " "))
			if indent != itemIndent+2 {
				continue
			}
		}
		if !strings.HasPrefix(trim, prefix) {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(trim, prefix))
		return strings.Trim(value, "\"'")
	}
	return ""
}

// parseClashProxySliceOrderPreserving 逐项转换 Clash proxies 列表，保留重复 IP 节点及格式错误节点的行位
func parseClashProxySliceOrderPreserving(proxies []any, source string) []NodeEntry {
	return parseClashProxySliceAt(proxies, source, 0)
}

func parseClashProxySliceAt(proxies []any, source string, indexOffset int) []NodeEntry {
	out := make([]NodeEntry, 0, len(proxies))
	for idx, item := range proxies {
		slotIdx := indexOffset + idx
		// Some subscriptions put sharing links directly in a YAML proxies
		// sequence. They are still nodes, not anonymous/unknown rows; parse
		// them through the same line parser while retaining their slot order.
		if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
			if parsed, err := parseLinesOrderPreserving([]byte(text), source); err == nil && len(parsed) > 0 {
				out = append(out, parsed...)
				continue
			}
		}
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			out = append(out, NodeEntry{Source: source, Name: fmt.Sprintf("未命名节点-%d", slotIdx+1), Type: "unknown", ParseError: "节点配置格式不合法"})
			continue
		}
		cloned := maps.Clone(m)
		origName := strings.TrimSpace(toString(cloned["name"]))
		origType := strings.ToLower(strings.TrimSpace(toString(cloned["type"])))

		// 跳过策略组或路由动作（select/url-test/direct/reject 等）
		if _, isPolicy := nonProxyTypes[origType]; isPolicy {
			continue
		}

		if NormalizeNode(cloned) {
			out = append(out, mapToEntry(cloned, origName, source))
		} else {
			if origName == "" {
				origName = fmt.Sprintf("未命名节点-%d", slotIdx+1)
			}
			if origType == "" {
				origType = "unknown"
			}
			srv := formatHostPort(toString(m["server"]), toString(m["port"]))
			out = append(out, NodeEntry{
				Source:     source,
				Name:       origName,
				Type:       origType,
				Server:     srv,
				ParseError: "节点配置字段缺失或不合法",
			})
		}
	}
	return out
}

// looksLikeNodeLine 判断一行是否「明显是节点」，用于在非代理 INI 段之后识别混排文件里的节点行。
// 只认三种无歧义形态：分享链接（scheme://）、单行 YAML/JSON 对象（{...}）、裸 host:port。
// Surge/Loon 的规则行（DOMAIN-SUFFIX,example.com,DIRECT、URL-REGEX,^http://...、key=value）都不会命中：
// 逗号和 ^ 让 isValidSchemePrefix 直接失败，host:port 也会被多余的分隔符挡掉。
func looksLikeNodeLine(raw []byte) bool {
	line := bytes.TrimSpace(raw)
	if len(line) >= 2 && line[0] == '-' && line[1] == ' ' {
		line = bytes.TrimSpace(line[2:])
	}
	if len(line) == 0 {
		return false
	}
	head, _, _ := bytes.Cut(line, []byte("#"))
	if idx := bytes.Index(head, []byte("://")); idx > 0 && !bytes.ContainsAny(head, " \t") && isValidSchemePrefix(string(head[:idx])) {
		return true
	}
	if line[0] == '{' && line[len(line)-1] == '}' {
		return true
	}
	if _, _, _, ok := splitBareHostPort(string(line)); ok {
		return true
	}
	return false
}

func splitBareHostPort(line string) (host, port, endpoint string, ok bool) {
	endpoint = line
	if at := strings.LastIndexByte(line, '@'); at >= 0 {
		prefix := line[:at]
		eq, colon := strings.IndexByte(prefix, '='), strings.IndexByte(prefix, ':')
		if eq < 0 || (colon >= 0 && colon < eq) {
			endpoint = line[at+1:]
		}
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || strings.Contains(host, "=") || ToIntPort(port) <= 0 {
		return "", "", "", false
	}
	return host, port, endpoint, true
}

var reProxySchemeStart = func() *regexp.Regexp {
	// 只使用真正可解析的 scheme；sortedProtocolKeys 还含文件名启发式的 http2，
	// 不能把它当作分享链接 scheme 拆分输入。
	keys := make([]string, 0, len(protocolSchemes))
	for key := range protocolSchemes {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	return regexp.MustCompile(`(?i)(?:` + strings.Join(keys, "|") + `)://`)
}()

// splitConcatenatedProxyURIs 处理订阅源中“两条分享链接被粘在同一物理行”的
// 情形。只有第二个 scheme 出现在首个 # 后、且片段前没有 ?/= 分隔时才拆分，
// 避免把 ws-headers 等查询值里的 Origin:https://... 误当成 another node。
// 返回 nil 表示不是可安全拆分的粘连行，调用方保留原有单行解析行为。
func splitConcatenatedProxyURIs(line string) []string {
	matches := reProxySchemeStart.FindAllStringIndex(line, -1)
	if len(matches) < 2 || matches[0][0] != 0 {
		return nil
	}
	firstFragment := strings.IndexByte(line, '#')
	if firstFragment < 0 {
		return nil
	}
	for _, match := range matches[1:] {
		start := match[0]
		if start <= firstFragment {
			continue
		}
		fragmentPrefix := line[firstFragment+1 : start]
		if strings.ContainsAny(fragmentPrefix, "?= \t\r\n") {
			continue
		}
		suffix := line[start:]
		if !strings.Contains(suffix, "#") && !strings.Contains(suffix, "@") {
			continue
		}
		rest := splitConcatenatedProxyURIs(suffix)
		if len(rest) == 0 {
			rest = []string{suffix}
		}
		return append([]string{line[:start]}, rest...)
	}
	return nil
}

// parseLinesOrderPreserving 按行及 URI 顺序解析所有行级订阅格式（绝不去重；
// 粘连 URI 会拆分，因此物理行数不等于最终节点槽位数）
func parseLinesOrderPreserving(data []byte, source string) ([]NodeEntry, error) {
	var entries []NodeEntry
	currentSection := ""

	var processLine func(rawLine []byte, depth int)
	processLine = func(rawLine []byte, depth int) {
		lineBytes := bytes.TrimSpace(rawLine)
		if len(lineBytes) == 0 {
			return
		}
		// 跳过注释行
		if lineBytes[0] == '#' || lineBytes[0] == ';' ||
			(len(lineBytes) >= 2 && lineBytes[0] == '/' && lineBytes[1] == '/') {
			return
		}

		// INI Section 跟踪（如 Surfboard/Surge 的 [General], [Proxy], [Proxy Group], [Rule], QuanX 的 [server_local]）
		if lineBytes[0] == '[' && lineBytes[len(lineBytes)-1] == ']' {
			currentSection = strings.ToLower(strings.TrimSpace(string(lineBytes[1 : len(lineBytes)-1])))
			return
		}

		// 若处于 Surfboard/Surge/QuanX 的非代理段（如 [Rule]、[Proxy Group]、[General]、[Host]），默认跳过。
		// 但真实订阅里经常是「一段 INI 配置 + 后面自由格式的节点」混排：这时段状态会一直粘着，
		// 把后面所有节点静默丢掉。因此只要这一行明显是节点，就认定段已经结束、复位后照常解析。
		if currentSection != "" && !isBracketProxySection(currentSection) {
			if !looksLikeNodeLine(lineBytes) {
				return
			}
			slog.Debug("非代理段后出现节点行，按混排文件处理并复位段状态", "section", currentSection)
			currentSection = ""
		}

		// 剥离 YAML 列表前缀 "- "
		trimmed := lineBytes
		if bytes.HasPrefix(trimmed, []byte("- ")) {
			trimmed = bytes.TrimSpace(trimmed[2:])
			if len(trimmed) == 0 {
				return
			}
		}

		// A. 内联 Base64 块递归展开（最多 2 层）
		if depth < 2 && len(trimmed) >= 16 && !bytes.Contains(trimmed, []byte("://")) &&
			bytes.IndexByte(trimmed, ':') < 0 &&
			trimmed[0] != '{' && looksLikeBase64(trimmed) {
			if dec, err := decodeBase64Bytes(trimmed); err == nil && isPrintableText(dec) &&
				(bytes.Contains(dec, []byte("://")) || bytes.Contains(dec, []byte("="))) {
				dec = normalizeLineEndings(bytes.TrimPrefix(dec, []byte{0xEF, 0xBB, 0xBF}))
				forEachLine(dec, func(dl []byte) bool {
					processLine(dl, depth+1)
					return true
				})
				return
			}
		}

		lineStr := string(trimmed)

		// B. ssd:// 单行链接
		if len(lineStr) >= 6 && strings.EqualFold(lineStr[:6], "ssd://") {
			if ssdEntries := parseSSDURI(lineStr, source); len(ssdEntries) > 0 {
				entries = append(entries, ssdEntries...)
				return
			}
		}

		// C. 标准或扩展代理 URI（vless://, anytls://, vmess://, ss://, ssr://, hy2://, hysteria2://, trojan://, tuic://, wg://, mieru://, snell://, socks5://, http:// 等）
		if schemeIdx := strings.Index(lineStr, "://"); schemeIdx > 0 && isValidSchemePrefix(lineStr[:schemeIdx]) {
			scheme := strings.ToLower(lineStr[:schemeIdx])
			if _, known := protocolSchemes[scheme]; known {
				entries = append(entries, parseSingleURIOrderPreserving(lineStr, scheme, source)...)
				return
			}
			// 这是类似节点链接但未知的协议，保留原槽位，不猜测连接方式。
			entries = append(entries, brokenURIEntry(extractURIFragmentName(lineStr), scheme, source, "不支持的代理协议"))
			return
		}

		// 无协议的 host:port 无法确定代理类型，保留为错误行而非猜测（排除含 '=' 的键值代理行）。
		// 若行含 user@host 或 user:pass@host，入口只保留 @ 后的 host:port；前缀可能是代理凭据。
		if _, _, hostPort, ok := splitBareHostPort(lineStr); ok {
			entries = append(entries, NodeEntry{Source: source, Name: hostPort, Type: "unknown", Server: hostPort, ParseError: "缺少代理协议"})
			return
		}

		// D. 单行 JSON / YAML Flow 对象（如 `{name: ..., type: vless, ...}` 或 Sing-Box / Xray 单行 outbound JSON）
		if trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}' {
			var obj map[string]any
			if safeYAMLUnmarshal(trimmed, &obj) == nil && len(obj) > 0 {
				var sbEntries []NodeEntry
				if outbounds, ok := obj["outbounds"].([]any); ok {
					if isXrayOutbounds(outbounds) {
						entries = append(entries, mapsToEntries(ConvertXrayOutbounds(outbounds), source)...)
						return
					}
					sbEntries = append(sbEntries, mapsToEntries(ConvertSingBoxOutbounds(outbounds), source)...)
				}
				if endpoints, ok := obj["endpoints"].([]any); ok {
					sbEntries = append(sbEntries, mapsToEntries(ConvertSingBoxOutbounds(endpoints), source)...)
				}
				if len(sbEntries) > 0 {
					entries = append(entries, sbEntries...)
					return
				}
				if _, hasProto := obj["protocol"]; hasProto {
					if converted := ConvertXrayOutbounds([]any{obj}); len(converted) > 0 {
						entries = append(entries, mapsToEntries(converted, source)...)
					}
					return
				}
				if _, hasType := obj["type"]; hasType {
					if isSingBoxOutboundObj(obj) {
						entries = append(entries, mapsToEntries(ConvertSingBoxOutbounds([]any{obj}), source)...)
						return
					}
					entries = append(entries, parseClashProxySliceOrderPreserving([]any{obj}, source)...)
					return
				}
			}
		}

		// E. Surfboard / Surge / Loon / Shadowrocket / Quantumult X 键值配置行
		// 仅检查 '=' 左侧是否含 "://"：ws-headers="Origin:https://example.com" 等值内 URL 必须照常解析。
		if eqIdx := strings.IndexByte(lineStr, '='); eqIdx > 0 && !strings.Contains(lineStr[:eqIdx], "://") {
			if kvNodes := ParseBracketKVProxies(trimmed); len(kvNodes) > 0 {
				entries = append(entries, mapsToEntries(kvNodes, source)...)
				return
			}
			// 只保留能识别为节点的损坏键值行，策略动作及非代理配置不生成节点。
			if entry, ok := brokenBracketProxyEntry(lineStr, currentSection, source); ok {
				entries = append(entries, entry)
				return
			}
		}
	}

	forEachLine(data, func(rawLine []byte) bool {
		processLine(rawLine, 0)
		return true
	})

	if len(entries) == 0 {
		return nil, fmt.Errorf("未识别到有效行级节点")
	}
	return entries, nil
}

func isSingBoxOutboundObj(obj map[string]any) bool {
	if _, hasSP := obj["server_port"]; hasSP {
		return true
	}
	if _, hasTag := obj["tag"]; hasTag {
		if _, hasName := obj["name"]; !hasName {
			return true
		}
	}
	return false
}

// brokenBracketProxyEntry 保留无效 Surge/QuanX 节点的行位，不保留凭据。
func brokenBracketProxyEntry(line, section, source string) (NodeEntry, bool) {
	left, right, ok := strings.Cut(line, "=")
	if !ok {
		return NodeEntry{}, false
	}
	left = strings.Trim(strings.TrimSpace(left), "\"'")
	parts := splitBracketArgs(right)
	if left == "" {
		return NodeEntry{}, false
	}
	typ := strings.ToLower(strings.TrimSpace(parts[0]))
	name := left
	// server_local 中键是协议名；tag 是可选显示名。
	if section == "server_local" && isQuanXType(strings.ToLower(left)) {
		typ = strings.ToLower(left)
		name = typ
		for _, arg := range parts[1:] {
			key, value, found := strings.Cut(arg, "=")
			if found && strings.EqualFold(strings.TrimSpace(key), "tag") {
				if value = unquoteBracketValue(value); value != "" {
					name = value
				}
			}
		}
	} else {
		if _, policy := nonProxyTypes[typ]; policy {
			return NodeEntry{}, false
		}
		// 无 section 时必须是已知协议，避免把普通键值配置误认为节点。
		if section == "" && !isQuanXType(typ) && typ != "socks5-tls" && !IsKnownLinkScheme(typ) {
			return NodeEntry{}, false
		}
		if typ == "" {
			return NodeEntry{}, false
		}
	}
	return NodeEntry{Source: source, Name: name, Type: typ, ParseError: "节点配置字段缺失或不合法"}, true
}

// parseSingleURIOrderPreserving 解析一条或粘连的多条分享链接
// （绝不合并重复 IP/UUID，解析失败也保留对应槽位的错误记录）
func parseSingleURIOrderPreserving(rawLink, scheme, source string) []NodeEntry {
	// 同一物理行可能粘连了多条完整分享链接。在此统一拆分，覆盖行级订阅
	// 和 ParseProxyLinksAndConvert 两个入口；否则后一条 URI 会被误并入
	// 首条 URI 的 fragment，导致节点漏报和名称污染。
	if parts := splitConcatenatedProxyURIs(rawLink); len(parts) > 1 {
		var entries []NodeEntry
		for _, part := range parts {
			schemeIdx := strings.Index(part, "://")
			partScheme := "unknown"
			if schemeIdx > 0 {
				partScheme = strings.ToLower(part[:schemeIdx])
			}
			if schemeIdx <= 0 || !isValidSchemePrefix(part[:schemeIdx]) || !IsKnownLinkScheme(partScheme) {
				entries = append(entries, brokenURIEntry(extractURIFragmentName(part), partScheme, source, "节点链接格式解析失败"))
				continue
			}
			parsed := parseSingleURIOrderPreserving(part, partScheme, source)
			if len(parsed) == 0 {
				entries = append(entries, brokenURIEntry(extractURIFragmentName(part), partScheme, source, "节点链接格式解析失败"))
			} else {
				entries = append(entries, parsed...)
			}
		}
		return entries
	}

	cleaned, meta := stripInlineTrailingMeta(rawLink)
	if meta != "" && !strings.Contains(cleaned, "#") {
		if tag, _, _ := strings.Cut(meta, "|"); strings.TrimSpace(tag) != "" {
			cleaned += "#" + strings.TrimSpace(tag)
		}
	}

	// 提取 # 后的显式节点名（若有），避免底层转换器篡改同名后缀
	explicitName := extractURIFragmentName(cleaned)
	if err := echURIParseError(cleaned); err != nil {
		return []NodeEntry{brokenURIEntry(explicitName, scheme, source, err.Error())}
	}

	switch scheme {
	case "wireguard", "wg":
		if node := ParseWireGuardURI(cleaned); node != nil {
			return []NodeEntry{mapToEntry(node, explicitName, source)}
		}
		return []NodeEntry{brokenURIEntry(explicitName, "wireguard", source, "WireGuard 链接缺少密钥或参数错误")}

	case "ssr":
		if node := ParseSSRURI(cleaned); node != nil {
			return []NodeEntry{mapToEntry(node, explicitName, source)}
		}
		return []NodeEntry{brokenURIEntry(explicitName, "ssr", source, "SSR 链接解码失败")}
	}

	fixed := FixupProxyLink(cleaned)
	fixedBytes := []byte(fixed)

	// 1. 先检查是否需要走 ConvertsV2RayExtra（如明文 user:pass@ 的 http/socks5、snell://、mieru://）
	needExtraFirst := false
	switch scheme {
	case "snell", "mieru":
		needExtraFirst = true
	case "http", "https", "socks", "socks5", "socks5h":
		rest := cleaned[len(scheme)+3:]
		if pathIdx := strings.IndexAny(rest, "/?#"); pathIdx >= 0 {
			rest = rest[:pathIdx]
		}
		if atIdx := strings.IndexByte(rest, '@'); atIdx > 0 && strings.IndexByte(rest[:atIdx], ':') >= 0 {
			needExtraFirst = true
		}
	}

	triedExtra := false
	if needExtraFirst {
		triedExtra = true
		if extraNodes, err := ConvertsV2RayExtra(fixedBytes); err == nil {
			if res := nodesToEntries(extraNodes, scheme, explicitName, source); len(res) > 0 {
				return res
			}
		}
	}

	// 2. 标准 Mihomo V2Ray/通用 URI 解析（支持 ss, vmess, vless, anytls, trojan, hysteria, hysteria2, tuic, wireguard, mierus, masque, trusttunnel 等）
	if stdNodes, err := convert.ConvertsV2Ray(fixedBytes); err == nil && len(stdNodes) > 0 {
		if needsMihomoLinkPatchStr(fixed) {
			patchMihomoNodesFromLinks(stdNodes, []string{fixed})
		}
		if res := nodesToEntries(stdNodes, scheme, explicitName, source); len(res) > 0 {
			return res
		}
	}

	// 3. 扩展转换兜底（若步骤 1 已尝试过则不重复调用）
	if !triedExtra {
		if extraNodes, err := ConvertsV2RayExtra(fixedBytes); err == nil {
			if res := nodesToEntries(extraNodes, scheme, explicitName, source); len(res) > 0 {
				return res
			}
		}
	}

	return []NodeEntry{brokenURIEntry(explicitName, scheme, source, "节点链接格式解析失败")}
}

// parseSIP008Servers 解析 SIP008 标准 Shadowsocks JSON 格式
func parseSIP008Servers(servers []any, source string) []NodeEntry {
	return parseSIP008ServersAt(servers, source, 0)
}

func parseSIP008ServersAt(servers []any, source string, indexOffset int) []NodeEntry {
	var out []NodeEntry
	for idx, item := range servers {
		slotIdx := indexOffset + idx
		m, ok := item.(map[string]any)
		if !ok {
			out = append(out, NodeEntry{Source: source, Name: fmt.Sprintf("SIP008 第 %d 项", slotIdx+1), Type: "ss", ParseError: "SIP008 节点不是对象"})
			continue
		}
		srv := strings.TrimSpace(toString(m["server"]))
		port := ToIntPort(m["server_port"])
		if port == 0 {
			port = ToIntPort(m["port"])
		}
		cipher := strings.TrimSpace(toString(m["method"]))
		if cipher == "" {
			cipher = strings.TrimSpace(toString(m["encryption"]))
		}
		password := toString(m["password"])
		name := strings.TrimSpace(toString(m["remarks"]))
		if name == "" {
			name = strings.TrimSpace(toString(m["name"]))
		}
		if name == "" {
			name = fmt.Sprintf("SS-%s:%d", srv, port)
		}

		node := map[string]any{
			"name":     name,
			"type":     "ss",
			"server":   srv,
			"port":     port,
			"cipher":   cipher,
			"password": password,
			"udp":      true,
		}
		if plugin := strings.TrimSpace(toString(m["plugin"])); plugin != "" {
			if !applySIP008Plugin(node, plugin, toString(m["plugin_opts"])) {
				out = append(out, NodeEntry{Source: source, Name: name, Type: "ss", Server: formatHostPort(srv, fmt.Sprint(port)), ParseError: "不支持的 Shadowsocks 插件或无效插件选项"})
				continue
			}
		}
		if NormalizeNode(node) {
			out = append(out, mapToEntry(node, name, source))
		} else {
			out = append(out, NodeEntry{
				Source:     source,
				Name:       name,
				Type:       "ss",
				Server:     formatHostPort(srv, fmt.Sprint(port)),
				ParseError: fmt.Sprintf("SIP008 第 %d 项参数不完整", slotIdx+1),
			})
		}
	}
	return out
}

// applySIP008PluginValue accepts both SIP008's semicolon-separated string and
// Sing-Box's object form without passing an unparsed plugin through to Mihomo.
func applySIP008PluginValue(node map[string]any, plugin string, raw any) bool {
	var opts string
	switch value := raw.(type) {
	case nil:
	case string:
		opts = value
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			text, ok := sip008PluginScalar(value[key])
			if !ok || strings.TrimSpace(key) == "" {
				return false
			}
			parts = append(parts, strings.TrimSpace(key)+"="+text)
		}
		opts = strings.Join(parts, ";")
	case map[string]string:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			if strings.TrimSpace(key) == "" {
				return false
			}
			parts = append(parts, strings.TrimSpace(key)+"="+value[key])
		}
		opts = strings.Join(parts, ";")
	default:
		return false
	}
	return applySIP008Plugin(node, plugin, opts)
}

func sip008PluginScalar(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	default:
		return "", false
	}
}

func applySIP008Plugin(node map[string]any, plugin, optsStr string) bool {
	pLower := strings.ToLower(plugin)
	opts := make(map[string]any)
	for _, part := range strings.Split(optsStr, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if k, v, ok := strings.Cut(part, "="); ok {
			opts[strings.TrimSpace(k)] = strings.TrimSpace(v)
		} else if part == "tls" {
			opts["tls"] = true
		}
	}

	switch {
	case pLower == "obfs" || pLower == "obfs-local" || pLower == "simple-obfs":
		node["plugin"] = "obfs"
		pOpts := make(map[string]any)
		if m, ok := opts["obfs"]; ok {
			pOpts["mode"] = m
		}
		if h, ok := opts["obfs-host"]; ok {
			pOpts["host"] = h
		}
		node["plugin-opts"] = pOpts
	case pLower == "v2ray-plugin":
		node["plugin"] = "v2ray-plugin"
		pOpts := map[string]any{"mode": "websocket"}
		if m, ok := opts["mode"]; ok {
			pOpts["mode"] = m
		}
		if value, ok := opts["tls"]; ok {
			switch v := value.(type) {
			case bool:
				pOpts["tls"] = v
			case string:
				enabled, err := strconv.ParseBool(v)
				if err != nil {
					return false
				}
				pOpts["tls"] = enabled
			default:
				return false
			}
		}
		if h, ok := opts["host"]; ok {
			pOpts["host"] = h
		}
		if p, ok := opts["path"]; ok {
			pOpts["path"] = p
		}
		node["plugin-opts"] = pOpts
	default:
		return false
	}
	return true
}

// parseSSDURI 解析 ssd:// (ShadowsocksD) 订阅
func parseSSDURI(raw, source string) []NodeEntry {
	payload := strings.TrimSpace(raw[6:])
	dec, err := decodeBase64Bytes([]byte(payload))
	if err != nil {
		return nil
	}
	var ssd struct {
		Airport    string            `json:"airport"`
		Port       int               `json:"port"`
		Encryption string            `json:"encryption"`
		Password   string            `json:"password"`
		Plugin     string            `json:"plugin"`
		PluginOpts string            `json:"plugin_options"`
		Servers    []json.RawMessage `json:"servers"`
	}
	if err := json.Unmarshal(dec, &ssd); err != nil || len(ssd.Servers) == 0 {
		return nil
	}

	var out []NodeEntry
	for idx, rawItem := range ssd.Servers {
		var s map[string]any
		if err := json.Unmarshal(rawItem, &s); err != nil || s == nil {
			out = append(out, NodeEntry{
				Source:     source,
				Name:       fmt.Sprintf("SSD 第 %d 项", idx+1),
				Type:       "ss",
				ParseError: "SSD 节点不是对象",
			})
			continue
		}
		srv := strings.TrimSpace(toString(s["server"]))
		port := ToIntPort(s["port"])
		if port == 0 {
			port = ssd.Port
		}
		cipher := strings.TrimSpace(toString(s["encryption"]))
		if cipher == "" {
			cipher = ssd.Encryption
		}
		pwd := toString(s["password"])
		if pwd == "" {
			pwd = ssd.Password
		}
		plugin := strings.TrimSpace(toString(s["plugin"]))
		if plugin == "" {
			plugin = ssd.Plugin
		}
		pluginOpts := toString(s["plugin_options"])
		if pluginOpts == "" {
			pluginOpts = ssd.PluginOpts
		}
		name := strings.TrimSpace(toString(s["remarks"]))
		if name == "" {
			name = fmt.Sprintf("%s-%s:%d", ssd.Airport, srv, port)
		}

		node := map[string]any{
			"name":     name,
			"type":     "ss",
			"server":   srv,
			"port":     port,
			"cipher":   cipher,
			"password": pwd,
			"udp":      true,
		}
		if plugin != "" && !applySIP008Plugin(node, plugin, pluginOpts) {
			out = append(out, NodeEntry{Source: source, Name: name, Type: "ss", Server: formatHostPort(srv, fmt.Sprint(port)), ParseError: "不支持的 Shadowsocks 插件或无效插件选项"})
			continue
		}
		if NormalizeNode(node) {
			out = append(out, mapToEntry(node, name, source))
		} else {
			out = append(out, NodeEntry{
				Source:     source,
				Name:       name,
				Type:       "ss",
				Server:     formatHostPort(srv, fmt.Sprint(port)),
				ParseError: "SSD 节点参数不完整",
			})
		}
	}
	return out
}

func extractURIFragmentName(link string) string {
	// vmess://base64 的名称在 JSON ps 字段中，若无 # 则返回空。
	// 按 RFC 3986 从首个 # 起截取 fragment，避免节点名自带 #（如 "HK #01"）时丢掉前半段。
	idx := strings.IndexByte(link, '#')
	if idx < 0 || idx == len(link)-1 {
		return ""
	}
	frag := strings.TrimSpace(link[idx+1:])
	if unesc, err := url.PathUnescape(frag); err == nil && strings.TrimSpace(unesc) != "" {
		return strings.TrimSpace(unesc)
	}
	return frag
}

func mapsToEntries(nodes []map[string]any, source string) []NodeEntry {
	out := make([]NodeEntry, 0, len(nodes))
	for _, n := range nodes {
		if n == nil {
			continue
		}
		out = append(out, mapToEntry(n, "", source))
	}
	return out
}

// nodesToEntries 把内核转换结果统一成 NodeEntry：http 链接补 tls=false、NormalizeNode 过滤，
// 单节点时把显式名字当成节点名。三条转换兜底（扩展优先 / 标准 / 扩展收尾）共用同一套规则，
// 避免同一段循环抄三遍后只改到其中一处。
func nodesToEntries(nodes []map[string]any, scheme, explicitName, source string) []NodeEntry {
	var res []NodeEntry
	for _, n := range nodes {
		if scheme == "http" {
			if _, hasTLS := n["tls"]; !hasTLS {
				n["tls"] = false
			}
		}
		// Unsupported ECH options are a row-level parse error, not a reason to
		// silently drop the slot before NormalizeNode can handle the node.
		if err := echOptionsMapParseError(n); err != nil {
			n["_node_checker_parse_error"] = err.Error()
			res = append(res, mapToEntry(n, explicitName, source))
			continue
		}
		if !NormalizeNode(n) {
			continue
		}
		nameOverride := ""
		if len(nodes) == 1 {
			nameOverride = explicitName
		}
		res = append(res, mapToEntry(n, nameOverride, source))
	}
	return res
}

func mapToEntry(n map[string]any, explicitName, source string) NodeEntry {
	reason, _ := n["_node_checker_parse_error"].(string)
	if reason == "" {
		if err := echOptionsMapParseError(n); err != nil {
			reason = err.Error()
		}
	}
	if reason != "" {
		name := strings.TrimSpace(explicitName)
		if name == "" {
			name = strings.TrimSpace(toString(n["name"]))
		}
		return NodeEntry{Source: source, Name: name, Type: toString(n["type"]), ParseError: reason}
	}
	name := strings.TrimSpace(explicitName)
	if name != "" {
		n["name"] = name
	} else {
		name = strings.TrimSpace(toString(n["name"]))
	}
	typ := strings.ToLower(strings.TrimSpace(toString(n["type"])))
	srv := formatHostPort(toString(n["server"]), toString(n["port"]))
	if typ == "wireguard" && (strField(n, "server") == "" || ToIntPort(n["port"]) <= 0 || ToIntPort(n["port"]) > 65535) {
		if peers, ok := n["peers"].([]any); ok {
			for _, peer := range peers {
				if pm, ok := peer.(map[string]any); ok && strField(pm, "server") != "" && ToIntPort(pm["port"]) > 0 && ToIntPort(pm["port"]) <= 65535 {
					srv = formatHostPort(strField(pm, "server"), toString(pm["port"]))
					break
				}
			}
		}
	}
	if name == "" {
		name = fmt.Sprintf("%s-%s", typ, srv)
		n["name"] = name
	}
	return NodeEntry{
		Source:    source,
		Name:      name,
		Type:      typ,
		Server:    srv,
		RawConfig: n,
	}
}

func brokenURIEntry(explicitName, scheme, source, reason string) NodeEntry {
	name := redact.Text(explicitName)
	if name == "" {
		name = fmt.Sprintf("无名称的%s节点（解析失败）", scheme)
	}
	return NodeEntry{
		Source:     source,
		Name:       name,
		Type:       scheme,
		ParseError: reason,
	}
}

func formatHostPort(host, port string) string {
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if host == "" {
		return ""
	}
	if port == "" || port == "0" || port == "<nil>" {
		return host
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return fmt.Sprintf("[%s]:%s", host, port)
	}
	return fmt.Sprintf("%s:%s", host, port)
}

// orderedClashProviderURLs 使用 YAML 的键序保留 provider 及其相对 proxies 的文档顺序。
// 仅当输入不是有效 YAML 或缺少键序时，回退到 map 的确定性名称排序。
func orderedClashProviderURLs(data []byte, root map[string]any) ([]string, bool) {
	fallback := ExtractClashProviderURLs(root)
	var doc yaml.MapSlice
	if err := safeYAMLUnmarshal(data, &doc, yaml.UseOrderedMap()); err != nil {
		return fallback, false
	}
	providersPos, proxiesPos := -1, -1
	var names []string
	for i, item := range doc {
		switch item.Key {
		case "proxy-providers":
			providersPos = i
			if providers, ok := item.Value.(yaml.MapSlice); ok {
				for _, provider := range providers {
					if key, ok := provider.Key.(string); ok {
						names = append(names, key)
					}
				}
			}
		case "proxies":
			proxiesPos = i
		}
	}
	providersFirst := providersPos >= 0 && (proxiesPos < 0 || providersPos < proxiesPos)
	if len(names) == 0 {
		return fallback, providersFirst
	}
	provMap, _ := root["proxy-providers"].(map[string]any)
	var urls []string
	seen := make(map[string]bool, len(names))
	for _, key := range names {
		if seen[key] {
			continue
		}
		seen[key] = true
		if u := clashProviderURL(provMap[key]); u != "" {
			urls = append(urls, u)
		}
	}
	var remaining []string
	for key := range provMap {
		if !seen[key] {
			remaining = append(remaining, key)
		}
	}
	sort.Strings(remaining)
	for _, key := range remaining {
		if u := clashProviderURL(provMap[key]); u != "" {
			urls = append(urls, u)
		}
	}
	return urls, providersFirst
}

func clashProviderURL(raw any) string {
	pm, ok := raw.(map[string]any)
	if !ok {
		return ""
	}
	if u := strings.TrimSpace(toString(pm["url"])); u != "" {
		full := EnsureScheme(u)
		if !IsIgnoredURL(full) {
			return full
		}
	}
	return ""
}

// ExtractClashProviderURLs 从 Clash 配置的 proxy-providers 字段按 provider 名称字典序提取远程订阅地址
// （Go map 不保留 YAML 声明顺序，按键名排序保证输出与截断结果确定性）。
func ExtractClashProviderURLs(root map[string]any) []string {
	provMap, ok := root["proxy-providers"].(map[string]any)
	if !ok || len(provMap) == 0 {
		return nil
	}
	var urls []string
	keys := make([]string, 0, len(provMap))
	for key := range provMap {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if u := clashProviderURL(provMap[key]); u != "" {
			urls = append(urls, u)
		}
	}
	return urls
}

var reFallbackProxyLinks = regexp.MustCompile(`(?i)(?:vmess|vless|ss|ssr|trojan|hysteria2|hy2|hysteria|tuic|anytls|wireguard|wg|mierus|mieru|snell|socks5|socks5h|socks)://[^\s"'<>` + "`" + `\x00-\x1f]+`)

// FallbackExtractV2Ray 从 HTML/Markdown 混排文本中正则提取代理分享链接（不去重、保序）
func FallbackExtractV2Ray(data []byte) []map[string]any {
	matches := reFallbackProxyLinks.FindAllString(string(data), -1)
	if len(matches) == 0 {
		return nil
	}
	var out []map[string]any
	for _, link := range matches {
		link = strings.TrimRight(link, ".,;)]}>\"'")
		scheme, _, ok := strings.Cut(link, "://")
		if !ok {
			continue
		}
		for _, entry := range parseSingleURIOrderPreserving(link, strings.ToLower(scheme), "") {
			if entry.ParseError == "" && entry.RawConfig != nil {
				out = append(out, entry.RawConfig)
			}
		}
	}
	return out
}
