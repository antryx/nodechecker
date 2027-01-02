package parser

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/redact"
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
		config.ChromeDesktopUA,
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
