// Package kernellog 采集 Mihomo 内核日志（订阅其内部日志流），
// 用于 -debug 时把「DNS 解析失败 / TLS 握手失败 / 代理协议被拒」等真实原因写入诊断文件。
//
// 注意：
//   - Mihomo 的日志分发器要求订阅者持续消费，否则会阻塞内核写日志的协程，
//     因此这里使用带缓冲的读取协程 + 非阻塞退订，保证既不拖慢主流程也不产生死锁；
//   - 内核日志里可能包含订阅域名 / SNI 等，仅在 -debug 且用户显式开启时才落盘。
package kernellog

import (
	"strings"
	"sync"

	"github.com/metacubex/mihomo/log"
)

const maxLineLen = 600

// Capture 开始采集内核日志，返回停止函数；调用停止函数后把收集到的行追加到 out
func Capture(out *[]string, maxLines int) func() {
	if maxLines <= 0 {
		maxLines = 200
	}

	var lines []string
	var stopOnce sync.Once
	done := make(chan struct{})
	sub := log.Subscribe()
	// 消费协程在退订完成后读完已排队事件并退出。退订时它仍持续消费，避免阻塞分发器。
	go func() {
		defer close(done)
		for ev := range sub {
			if len(lines) < maxLines {
				lines = append(lines, truncLine(ev.Payload))
			}
		}
	}()
	return func() {
		stopOnce.Do(func() {
			log.UnSubscribe(sub)
			<-done
			if out != nil {
				*out = append(*out, lines...)
			}
		})
	}
}

func truncLine(s string) string {
	s = strings.TrimRight(s, "\r\n")
	r := []rune(s)
	if len(r) <= maxLineLen {
		return s
	}
	return string(r[:maxLineLen]) + "…"
}
