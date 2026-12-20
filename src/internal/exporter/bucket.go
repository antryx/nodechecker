package exporter

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/redact"
)

// 来源桶名（source bucket）是「一条来源」在所有产物里的统一标识：
// 诊断日志的一级目录（logs/<桶名>/<时间>/）与分源 CSV 的文件名片段都用它。
//
// 推导规则刻意只依赖该来源自身，不依赖「本次还配了哪些来源」：
// 若采用「只有撞名才加后缀」的做法，删掉一条订阅就会让另一条的桶名改变，
// 历史日志目录随之错位。因此：
//   - 配了别名               → 别名；
//   - 本地文件               → 文件名；
//   - 手动节点               → 手动节点；
//   - 订阅                   → 主机名 + 路径里有意义的各段
//     （如 raw.githubusercontent.com_Barabama_FreeNodes_cfmem）；
//     跳过通用词（api / v1 / sub / refs …）与像令牌的段；
//     没有任何这样的段时 → 主机名 + URL 的 4 位哈希。
func DeriveSourceBucket(g parser.SourceGroup) string {
	if alias := strings.TrimSpace(g.Alias); alias != "" {
		return finishSourceBucket(alias)
	}
	switch g.Kind {
	case "file":
		return finishSourceBucket(filepath.Base(g.Source))
	case "subscription":
		host := "subscription"
		if u, err := url.Parse(strings.TrimSpace(g.Source)); err == nil && u.Hostname() != "" {
			host = u.Hostname()
			if segs := informativePathSegments(u.Path); len(segs) > 0 {
				// 路径太深时从最浅的一段开始丢，保留最具体的那几段（仍是 URL 的纯函数，不会漂移）。
				for len(segs) > 1 && len([]rune(strings.Join(segs, "_"))) > maxBucketPath {
					segs = segs[1:]
				}
				return finishSourceBucket(host + "_" + strings.Join(segs, "_"))
			}
		}
		return finishSourceBucket(host + "_" + shortHash(g.Source))
	default:
		return finishSourceBucket("手动节点")
	}
}

// finishSourceBucket 是所有输出路径段的最后防线：先脱敏已知订阅凭据，再清理
// 文件名字符。调用方不能绕过它直接拼接未经处理的来源字符串。
func finishSourceBucket(name string) string {
	return SanitizeSourceName(redact.Text(name))
}

// DeriveSourceBuckets 按顺序返回每个来源的桶名。
// 只有「同一条来源被原样配置两次」才会推导出相同结果，此时用 _2 兜底，
// 避免两个来源写进同一目录（这类重复本身已由 -validate 提示）。
func DeriveSourceBuckets(groups []parser.SourceGroup) []string {
	out := make([]string, len(groups))
	used := make(map[string]bool, len(groups))
	for i, g := range groups {
		name := DeriveSourceBucket(g)
		if used[strings.ToLower(name)] {
			for n := 2; ; n++ {
				candidate := fmt.Sprintf("%s_%d", name, n)
				if !used[strings.ToLower(candidate)] {
					name = candidate
					break
				}
			}
		}
		used[strings.ToLower(name)] = true
		out[i] = name
	}
	return out
}

// genericPathSegments 是「到处都是、区分不了来源」的路径片段（大小写不敏感）。
var genericPathSegments = map[string]bool{
	"api": true, "v1": true, "v2": true, "v3": true, "v4": true,
	"sub": true, "subs": true, "subscribe": true, "subscription": true,
	"link": true, "links": true, "client": true, "clients": true,
	"raw": true, "refs": true, "heads": true, "main": true, "master": true,
	"download": true, "downloads": true, "static": true, "cdn": true,
	"file": true, "files": true, "node": true, "nodes": true,
}

const (
	minBucketSegment = 3
	maxBucketSegment = 16
	maxBucketPath    = 40
)

// informativePathSegments 取出路径里所有「像来源标识」的片段：
// 跳过通用词、过短或过长、以及难以与令牌区分的片段（如 /sub/AbCdEf123456）。
// 之所以拼上全部片段而不是只取一段：同一个仓库下的多条订阅（…/nodes/cfmem.yaml、
// …/nodes/jichangx.txt）只靠一段无法区分，靠序号又会随增删漂移。
func informativePathSegments(p string) []string {
	var out []string
	for _, seg := range strings.Split(p, "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		// 常见节点文件名（v2ray.txt / nodes.yaml）保留扩展名没有意义
		if ext := filepath.Ext(seg); ext != "" && len(ext) <= 5 {
			seg = strings.TrimSuffix(seg, ext)
		}
		n := len([]rune(seg))
		if n < minBucketSegment || n > maxBucketSegment {
			continue
		}
		if genericPathSegments[strings.ToLower(seg)] || looksLikeSecret(seg) {
			continue
		}
		out = append(out, seg)
	}
	return out
}

// looksLikeSecret 判断路径片段更像凭据而不是名字。宁可保守：
// 误判的代价只是少一段可读信息（退化成哈希），漏判则会把令牌写进目录名。
func looksLikeSecret(seg string) bool {
	lower := strings.ToLower(seg)
	for _, kw := range []string{"token", "secret", "passwd", "password", "apikey", "api_key", "auth", "uuid", "sid", "sign"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	// 默认路径名不保留任何数字，因为纯小写字母数字串同样可能是 API key；
	// 短展示型 slug（如 cfmem、free-nodes）仍然可用于区分同仓库订阅。
	for _, r := range seg {
		if unicode.IsDigit(r) || unicode.IsNumber(r) {
			return true
		}
	}
	if len(seg) < minBucketSegment {
		return false
	}
	letters := 0
	for _, r := range seg {
		if !unicode.IsLetter(r) && r != '-' && r != '_' {
			return true
		}
		if unicode.IsLetter(r) {
			letters++
		}
	}
	// 只接受短小的可读展示名；长纯字母串也可能是不含数字的 token。
	maxLetters := 12
	return letters > maxLetters
}

// shortHash 取 URL 的 4 位十六进制摘要：同一 URL 恒定，删改其它来源都不会影响它。
func shortHash(s string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(s)))
	return hex.EncodeToString(sum[:])[:4]
}
