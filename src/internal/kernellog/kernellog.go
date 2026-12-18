// Package kernellog 采集 Mihomo 内核日志（订阅其内部日志流），
// 用于 -debug 时把「DNS 解析失败 / TLS 握手失败 / 代理协议被拒」等真实原因写入诊断文件。
//
// 注意：
//   - Mihomo 的日志分发器要求订阅者持续消费，否则会阻塞内核写日志的协程，
//     因此这里使用带缓冲的读取协程 + 非阻塞退订，保证既不拖慢主流程也不产生死锁；
//   - 内核日志里可能包含订阅域名 / SNI 等，仅在 -debug 且用户显式开启时才落盘。
package kernellog

import (
	"fmt"
	"strings"
	"sync"

	"github.com/antryx/nodechecker/internal/redact"
	"github.com/metacubex/mihomo/log"
)

const maxLineLen = 600

// CaptureStats 记录单次内核日志采集的总量、截断量与过滤量。
type CaptureStats struct {
	Total    int // 订阅流中收到的总行数
	Dropped  int // 超出 maxLines 被省略的中间行数
	Filtered int // 被噪声规则或 filter 丢弃的行数
}

// Capture 开始采集内核日志，返回停止函数；调用停止函数后把收集到的行追加到 out。
// 超出 maxLines 时保留头部与尾部，避免早期 DNS / 建连日志淹没最终报错。
func Capture(out *[]string, maxLines int) func() {
	return CaptureFiltered(out, maxLines, nil, nil)
}

// CaptureFiltered 在 Capture 基础上支持按行过滤无关日志，并可选回填统计信息。
// keep 返回 false 的行会被跳过并计入 stats.Filtered；out 与 stats 均为 nil 安全。
func CaptureFiltered(out *[]string, maxLines int, keep func(string) bool, stats *CaptureStats) func() {
	if maxLines <= 0 {
		maxLines = 200
	}

	buf := newHeadTailBuffer(maxLines)
	var localStats CaptureStats
	var stopOnce sync.Once
	done := make(chan struct{})
	sub := log.Subscribe()
	// 消费协程在退订完成后读完已排队事件并退出。退订时它仍持续消费，避免阻塞分发器。
	go func() {
		defer close(done)
		for ev := range sub {
			localStats.Total++
			raw := strings.TrimRight(ev.Payload, "\r\n")
			if isNoisyDebugPayload(ev.LogLevel, raw) {
				localStats.Filtered++
				continue
			}
			// 先以完整原始 payload 交给 filter（兼容 [DNS] 前缀与长行尾部关键词），
			// 再仅对保留行做脱敏与限长，避免横跨截断边界的敏感值失去匹配上下文。
			if keep != nil && !keep(raw) {
				localStats.Filtered++
				continue
			}
			buf.add("[" + formatLevel(ev.LogLevel) + "] " + truncLine(redact.Text(raw)))
		}
	}()
	return func() {
		stopOnce.Do(func() {
			log.UnSubscribe(sub)
			<-done
			lines, dropped := buf.snapshot()
			localStats.Dropped = dropped
			if stats != nil {
				*stats = localStats
			}
			if out != nil && len(lines) > 0 {
				*out = append(*out, lines...)
			}
		})
	}
}

// headTailBuffer 保留前 headCap 行与末尾 tailCap 行（环形缓冲）。
// 发生省略且 maxLines >= 3 时会占用末尾 1 个槽位插入省略提示，确保总行数严格 <= maxLines。
type headTailBuffer struct {
	maxLines  int
	headCap   int
	tailCap   int
	head      []string
	tail      []string
	tailStart int
	tailCount int
	dropped   int
}

func newHeadTailBuffer(maxLines int) *headTailBuffer {
	headCap := 0
	switch {
	case maxLines <= 1:
		headCap = 0
	case maxLines == 2:
		headCap = 1
	default:
		headCap = max(maxLines/4, 1)
	}
	tailCap := maxLines - headCap
	return &headTailBuffer{
		maxLines: maxLines,
		headCap:  headCap,
		tailCap:  tailCap,
		head:     make([]string, 0, min(headCap, 8)),
	}
}

func (b *headTailBuffer) add(line string) {
	if len(b.head) < b.headCap {
		b.head = append(b.head, line)
		return
	}
	if len(b.tail) < b.tailCap {
		b.tail = append(b.tail, line)
		b.tailCount++
		return
	}
	b.tail[b.tailStart] = line
	b.tailStart = (b.tailStart + 1) % b.tailCap
	b.dropped++
}

func (b *headTailBuffer) snapshot() ([]string, int) {
	total := len(b.head) + b.tailCount
	if total == 0 {
		return nil, 0
	}
	dropped := b.dropped
	tailStart := b.tailStart
	tailCount := b.tailCount
	emitMarker := dropped > 0 && b.maxLines >= 3
	if emitMarker && tailCount > 0 {
		// 腾出 1 个槽位给省略提示行，保证返回总行数不超过 maxLines。
		tailStart = (tailStart + 1) % b.tailCap
		tailCount--
		dropped++
	}
	capOut := len(b.head) + tailCount
	if emitMarker {
		capOut++
	}
	out := make([]string, 0, capOut)
	out = append(out, b.head...)
	if emitMarker {
		out = append(out, fmt.Sprintf("... [已省略中间 %d 行内核日志；保留前 %d 行与末尾 %d 行] ...", dropped, len(b.head), tailCount))
	}
	for i := range tailCount {
		out = append(out, b.tail[(tailStart+i)%b.tailCap])
	}
	return out, dropped
}

func truncLine(s string) string {
	s = strings.TrimRight(s, "\r\n")
	r := []rune(s)
	if len(r) <= maxLineLen {
		return s
	}
	return string(r[:maxLineLen]) + "…"
}

func formatLevel(lvl log.LogLevel) string {
	switch lvl {
	case log.ERROR:
		return "ERROR"
	case log.WARNING:
		return "WARN"
	case log.INFO:
		return "INFO"
	case log.DEBUG:
		return "DEBUG"
	default:
		return strings.ToUpper(lvl.String())
	}
}

// isNoisyDebugPayload 过滤高并发下淹没缓冲的常规 DEBUG 握手过程噪声（REALITY / uTLS / XTLS 等）。
// 仅在 DEBUG 级别生效，且包含异常、认证、限流或 DNS 关键词时一律保留。
func isNoisyDebugPayload(lvl log.LogLevel, payload string) bool {
	if lvl != log.DEBUG {
		return false
	}
	low := strings.ToLower(payload)
	for _, keep := range []string{
		"fail", "err", "timeout", "deadline", "refused", "reset", "eof",
		"407", "429", "auth", "invalid", "mismatch", "reject", "denied",
		"closed", "fatal", "panic", "[dns]", "dns ",
	} {
		if strings.Contains(low, keep) {
			return false
		}
	}
	for _, noise := range []string{
		"reality ", "utls", "xtls ", "tls'", "tls handshake", "fingerprint",
	} {
		if strings.Contains(low, noise) {
			return true
		}
	}
	return false
}
