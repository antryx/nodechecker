package parser

import (
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"

	"github.com/goccy/go-json"
)

// FixupProxyLink 修复非标准链接头与常见转义
func FixupProxyLink(link string) string {
	if strings.Contains(link, "&amp;") {
		link = strings.ReplaceAll(link, "&amp;", "&")
	}
	if idx := strings.Index(link, "://"); idx > 0 {
		switch strings.ToLower(link[:idx]) {
		case "hy":
			return "hysteria://" + link[idx+3:]
		case "hy2":
			return "hysteria2://" + link[idx+3:]
		case "tuic5":
			return "tuic://" + link[idx+3:]
		case "socks5h":
			return "socks5://" + link[idx+3:]
		}
	}
	return link
}

// ToIntPort 覆盖常见 Go 数值类型，未知类型返回 0
func ToIntPort(v any) int {
	if v == nil {
		return 0
	}
	switch val := v.(type) {
	// 有符号整数
	case int:
		return val
	case int8:
		return int(val)
	case int16:
		return int(val)
	case int32:
		return int(val)
	case int64:
		return int(val)
	// 无符号整数（go-yaml 常用 uint64）；越界返回 0，避免回绕成负数
	case uint:
		if uint64(val) > math.MaxInt {
			return 0
		}
		return int(val)
	case uint8:
		return int(val)
	case uint16:
		return int(val)
	case uint32:
		if uint64(val) > math.MaxInt {
			return 0
		}
		return int(val)
	case uint64:
		if val > math.MaxInt {
			return 0
		}
		return int(val)
	// 浮点（JSON 默认 float64）；仅接受无小数部分且在 int 精确范围内的有限整数
	// 注意 64 位下 float64(math.MaxInt64) 会舍入到 2^63，必须用严格小于 0x1p63 判断。
	case float32:
		f := float64(val)
		if !floatInIntRange(f) {
			return 0
		}
		return int(f)
	case float64:
		if !floatInIntRange(val) {
			return 0
		}
		return int(val)
	// 很多 JSON 解析器开启 UseNumber 选项时会产生该类型
	case json.Number:
		if p, err := val.Int64(); err == nil && p >= math.MinInt && p <= math.MaxInt {
			return int(p)
		}
		return 0
	case string:
		s := strings.TrimSpace(val)
		if i := strings.IndexByte(s, '.'); i >= 0 {
			frac := s[i+1:]
			if i == 0 || frac == "" || strings.Trim(frac, "0") != "" {
				return 0
			}
			s = s[:i]
		}
		if p, err := strconv.Atoi(s); err == nil {
			return p
		}
		return 0
	default:
		return 0
	}
}

func floatInIntRange(f float64) bool {
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return false
	}
	if strconv.IntSize == 64 {
		return f >= -0x1p63 && f < 0x1p63
	}
	return f >= math.MinInt && f <= math.MaxInt
}

// ToBool 极其宽容的布尔值转换函数
func ToBool(v any) bool {
	if v == nil {
		return false
	}
	if b, ok := v.(bool); ok {
		return b
	}
	var s string
	if str, ok := v.(string); ok {
		s = strings.ToLower(strings.TrimSpace(str))
	} else {
		s = strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
	}
	return s == "true" || s == "1" || s == "yes" || s == "on"
}

func toString(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case int:
		return strconv.Itoa(val)
	case int8:
		return strconv.FormatInt(int64(val), 10)
	case int16:
		return strconv.FormatInt(int64(val), 10)
	case int32:
		return strconv.FormatInt(int64(val), 10)
	case int64:
		return strconv.FormatInt(val, 10)
	case uint:
		return strconv.FormatUint(uint64(val), 10)
	case uint8:
		return strconv.FormatUint(uint64(val), 10)
	case uint16:
		return strconv.FormatUint(uint64(val), 10)
	case uint32:
		return strconv.FormatUint(uint64(val), 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case uintptr:
		return strconv.FormatUint(uint64(val), 10)
	case float32:
		return strconv.FormatFloat(float64(val), 'f', -1, 32)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	case json.Number:
		return val.String()
	case bool:
		if val {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s, ok := v.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					return s
				}
			} else if s := strings.TrimSpace(toString(v)); s != "" {
				return s
			}
		}
	}
	return ""
}

// 辅助函数：快速检查字符串是否全为数字
func isDigit(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidPortRange(pr string) bool {
	aStr, bStr, ok := strings.Cut(strings.TrimSpace(pr), "-")
	if !ok || !isDigit(aStr) || !isDigit(bStr) {
		return false
	}
	a, err1 := strconv.Atoi(aStr)
	b, err2 := strconv.Atoi(bStr)
	return err1 == nil && err2 == nil && a >= 1 && a <= b && b <= 65535
}

// extractShortID 从 Reality 配置中提取 short-id
func extractShortID(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case []string:
		if len(val) > 0 {
			return val[0]
		}
		return ""
	case []any:
		if len(val) > 0 && val[0] != nil {
			return fmt.Sprintf("%v", val[0])
		}
		return ""
	case nil:
		return ""
	default:
		// 数字等其他类型：强制转字符串，并记录日志便于排查
		s := fmt.Sprintf("%v", val)
		slog.Debug("extractShortID: 非预期类型，已转换为字符串",
			"type", fmt.Sprintf("%T", v), "value", s)
		return s
	}
}
