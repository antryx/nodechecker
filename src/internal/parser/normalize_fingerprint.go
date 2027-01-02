package parser

import (
	"log/slog"
	"strings"
)

// knownClientFingerprints 与 mihomo component/tls/utls.go 的 fingerprints 表保持一致。
// 内核遇到表外取值只会打一条 Warn 然后退回标准库 TLS，握手指纹与订阅方预期不符且没有任何报错，
// 实测表现是「节点明明可用却频繁被拒/被墙」——所以这里显式纠正，并把原因写进调试日志。
var knownClientFingerprints = map[string]string{
	"chrome":  "chrome",
	"firefox": "firefox",
	"safari":  "safari",
	"ios":     "ios",
	"android": "android",
	"edge":    "edge",
	"360":     "360",
	"qq":      "qq",
	"random":  "random",

	// 不含 X25519MLKEM768 的经典指纹
	"chrome120":  "chrome120",
	"firefox120": "firefox120",
	"safari16":   "safari16",

	// 已废弃但内核仍认识的指纹
	"chrome_psk":                 "chrome_psk",
	"chrome_psk_shuffle":         "chrome_psk_shuffle",
	"chrome_padding_psk_shuffle": "chrome_padding_psk_shuffle",
	"chrome_pq":                  "chrome_pq",
	"chrome_pq_psk":              "chrome_pq_psk",
	"randomized":                 "randomized",
}

// clientFingerprintAliases 常见写法归一化（大小写不敏感）。
// 注意 "unsafe" 是机场面板的常见笔误：utls 没有这个指纹，内核会静默退回标准 TLS。
var clientFingerprintAliases = map[string]string{
	"chrome_auto":  "chrome",
	"firefox_auto": "firefox",
	"safari_auto":  "safari",
	"ios_auto":     "ios",
	"edge_auto":    "edge",
	"none":         "",
	"":             "",
}

// normalizeClientFingerprint 校验 client-fingerprint：
//   - 合法值原样保留（大小写归一）；
//   - 已知别名映射到内核实际认识的名称；
//   - 未知值（如 "unsafe"）删除该字段——内核本来也会退回标准 TLS，显式删除让行为可预期，
//     并在调试日志中记录，便于回答「为什么这个节点的 TLS 表现和订阅里写的不一样」。
func normalizeClientFingerprint(m map[string]any) {
	raw, ok := m["client-fingerprint"]
	if !ok {
		return
	}
	s, _ := raw.(string)
	s = strings.ToLower(strings.TrimSpace(s))
	if alias, isAlias := clientFingerprintAliases[s]; isAlias {
		s = alias
	}
	if s == "" {
		delete(m, "client-fingerprint")
		return
	}
	if v, known := knownClientFingerprints[s]; known {
		m["client-fingerprint"] = v
		return
	}
	slog.Debug("client-fingerprint 不在内核指纹表中，已删除以避免静默退回标准 TLS",
		"name", m["name"], "value", s)
	delete(m, "client-fingerprint")
}
