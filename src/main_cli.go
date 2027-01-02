package main

import (
	"net/netip"
	"net/url"
	"strings"

	"github.com/antryx/nodechecker/internal/config"
)

// applyCLIOverrides 对正常运行与 -validate 应用同一套命令行覆盖：
// -f / -u 为追加型输入（配置文件已有来源之后追加），标量选项与关闭类开关保持既有优先级与行为。
func applyCLIOverrides(cfg *config.Config, opts cliOverrides) {
	for _, arg := range opts.files {
		// 先把整个参数当作一个路径：已有文件名本身可能含逗号，不能一律按逗号拆分。
		if fileExists(arg) {
			cfg.Inputs.LocalFiles = append(cfg.Inputs.LocalFiles, arg)
			continue
		}
		cfg.Inputs.LocalFiles = append(cfg.Inputs.LocalFiles, splitCLIValues(arg)...)
	}
	cfg.Inputs.Subscriptions = append(cfg.Inputs.Subscriptions, collectCLIURLs(opts.subs)...)
	if opts.output != "" {
		cfg.Output.CSVFile = opts.output
	}
	if opts.concurrent > 0 {
		cfg.Network.Concurrent = opts.concurrent
	}
	if opts.nodeTimeout >= 0 {
		cfg.Network.NodeTimeoutSec = opts.nodeTimeout
	}
	if opts.noSpeed {
		cfg.SpeedTest.Enabled = false
	}
	if opts.noGeo {
		cfg.Network.SkipGeo = true
	}
	// -platforms 显式指定检测项：覆盖 unlock.platforms；-no-unlock 仍然优先。
	if ids := splitCLIValues(opts.platforms); len(ids) > 0 {
		cfg.Unlock.Enabled = true
		cfg.Unlock.Platforms = ids
	}
	if opts.noUnlock {
		cfg.Unlock.Enabled = false
	}
	if opts.noRetry {
		cfg.Advanced.Retry.Enabled = false
	}
	if opts.debug {
		cfg.Advanced.Debug = true
	}
	if opts.noProgress {
		cfg.Advanced.ProgressBar.Enabled = false
	}
	if opts.noColor {
		cfg.Advanced.ProgressBar.UseColor = false
	}
	if opts.noPreflight {
		cfg.Network.Preflight = false
	}
	// -debug 与 advanced.debug 共用同一个展开点：三个具体开关只在这里定义一次。
	cfg.ApplyDebugBundle()
}

func collectCLIURLs(args []string) []string {
	var out []string
	for _, arg := range args {
		out = append(out, splitURLValues(arg)...)
	}
	return out
}

// splitURLValues 处理 -u 的取值。逗号既是「多个订阅」的分隔符，也可能是订阅 URL 自己的一部分
// （查询串里的 token、路径里的逗号），所以不能无条件拆：
//   - 没有逗号 → 一条链接，原样使用；
//   - 有逗号 → 逐段检查是否每段都「像一个 URL 的开头」（带 :// 或 host 形状）。
//     全部像才按逗号拆成多条；只要有一段不像（例如 ?token=a,b 里的 b、路径里的 y），
//     就认为逗号属于 URL 本身，整串作为一条链接使用。
//
// 查询串或片段中的逗号后若是无协议主机名，保守地视为 URL 一部分；多个 URL 可显式写协议。
// 这样 https://host/sub?token=a,b 不会被腰斩，a.example.com/sub,b.example.com/sub 仍能拆成两条。
func splitURLValues(value string) []string {
	v := strings.TrimSpace(value)
	if v == "" {
		return nil
	}
	if !strings.Contains(v, ",") {
		return []string{v}
	}
	parts := splitCLIValues(v)
	if len(parts) < 2 {
		if len(parts) == 0 {
			return nil
		}
		// A trailing comma can be part of a single URL, not a separator.
		return []string{v}
	}
	for i, part := range parts {
		if !looksLikeURLStart(part) {
			return []string{v}
		}
		// A comma followed by a bare domain inside a query/fragment is ambiguous.
		// Keep it in the URL unless the next URL has an explicit HTTP(S) scheme.
		if i > 0 && strings.ContainsAny(parts[i-1], "?#") && !strings.HasPrefix(strings.ToLower(part), "http://") && !strings.HasPrefix(strings.ToLower(part), "https://") {
			return []string{v}
		}
	}
	// With more than one URL, keep terminal commas on the final value as
	// data: a delimiter at the end is indistinguishable from URL content.
	if trimmed := strings.TrimRight(v, ","); len(trimmed) < len(v) {
		parts[len(parts)-1] += v[len(trimmed):]
	}
	return parts
}

// looksLikeURLStart 判断逗号切开后的某一段是否像一条订阅地址的开头。
func looksLikeURLStart(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		return err == nil && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) && u.Hostname() != ""
	}
	u, err := url.Parse("http://" + s)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsValid()
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if !strings.Contains(host, ".") {
		return false
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}
