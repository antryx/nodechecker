package validate

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/unlock"
)

// checkProxyEnv 提醒系统代理环境变量存在（程序会忽略它）
func checkProxyEnv(res *Result) {
	for _, env := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			res.add(LevelInfo, "env."+env, fmt.Sprintf("检测到系统代理环境变量 %s=%s（程序连接节点和直接拉取订阅时均忽略它）", env, "[已隐藏]"),
				"如需通过代理拉取订阅，请用 inputs.sub_proxy 精确指定")
			break
		}
	}
}

// suggestPlatform 为拼错的平台 ID 给出最接近的正确 ID
func suggestPlatform(input string) string {
	lower := strings.ToLower(strings.TrimSpace(input))
	// 常见拼写纠正仅给建议；不会把它们当作有效 ID。
	shortForms := map[string]string{
		"ip": "ip_usage", "ipcategory": "ip_usage",
	}
	if v, ok := shortForms[lower]; ok {
		return fmt.Sprintf("是不是想写 %q？（公开 ID 见 config.yaml 的 unlock.platforms）", v)
	}
	best := ""
	bestDistance := 1 << 30
	for _, id := range unlock.AllPlatformIDs() {
		if len(lower) >= 3 && strings.Contains(id, lower) {
			return fmt.Sprintf("是不是想写 %q？（公开 ID 见 config.yaml 的 unlock.platforms）", id)
		}
		d := levenshtein(lower, id)
		if d < bestDistance {
			bestDistance = d
			best = id
		}
	}
	if best != "" && bestDistance <= 3 {
		return fmt.Sprintf("是不是想写 %q？（公开 ID 见 config.yaml 的 unlock.platforms）", best)
	}

	return "公开内置平台 ID 见 config.yaml 的 unlock.platforms"
}

// quotedIndexField 生成形如 unlock.platforms["3"] 的字段名：
// 带引号可以避免 [1] 被误认为是 [10]/[11] 的前缀，也便于用户直接在配置文件里定位。
func quotedIndexField(prefix string, i int) string {
	return fmt.Sprintf("%s[%q]", prefix, strconv.Itoa(i))
}

// activePlatformCount 与运行时（unlock.ActivePlatformIDs / 启动参数行 / CSV 列）使用同一口径，
// 并只统计能解析到内置检测器的 ID，避免拼错的 ID 计入「实际生效」。
func activePlatformCount(cfg *config.Config) int {
	seen := make(map[string]struct{})
	for _, pid := range unlock.ActivePlatformIDs(cfg.Unlock.Enabled, cfg.Unlock.Platforms) {
		if def, ok := unlock.GetPlatform(pid); ok {
			seen[def.ID] = struct{}{}
		}
	}
	return len(seen)
}

func looksLikeIP(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParseAddrPort(s); err == nil {
		return true
	}
	return false
}

func looksLikeDoH(s string) bool {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || !validURLAuthority(u) {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "tls", "quic":
		return true
	default:
		return false
	}
}

func onOff(b bool) string {
	if b {
		return "开启"
	}
	return "关闭"
}

// truncateRunes 按 rune 数截断并追加省略号「…」，用于终端警告里的用户输入片段。
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

// validURLAuthority 检查 URL 的主机和显式端口；不输出可能包含凭据的 URL。
func validURLAuthority(u *url.URL) bool {
	if u == nil || u.Hostname() == "" {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		return err == nil && n > 0 && n <= 65535
	}
	return true
}

// validHTTPURL 校验探测地址，避免只匹配前缀并泄露 URL 参数。
func validHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && validURLAuthority(u) && u.User == nil
}
