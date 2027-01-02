package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/exporter"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/redact"
	"github.com/antryx/nodechecker/internal/tester"
)

// printTraceSelfCheck 在 -debug 运行结束前自检节点链路：每个被测节点都应该恰好留下一份。
// 以前写入错误被 `_ =` 丢弃，数量对不上时只能靠人数目录；现在缺失序号和失败原因都会打出来。
func printTraceSelfCheck(sink *debuglog.Sink, entries []parser.NodeEntry, debugMode bool) {
	if !debugMode || sink == nil || !sink.Enabled() {
		return
	}
	written, errs := sink.TraceStats()
	var missing []string
	for _, e := range entries {
		if _, ok := written[e.Index]; !ok {
			missing = append(missing, fmt.Sprintf("%03d", e.Index))
		}
	}
	fmt.Printf("[诊断] 节点链路 %d/%d 份\n", len(written), len(entries))
	if len(missing) > 0 {
		fmt.Printf("[警告] 以下节点没有写出链路：%s\n", strings.Join(missing, ","))
	}
	for _, e := range errs {
		fmt.Fprintf(os.Stderr, "[警告] 节点链路写入失败 %s\n", e)
	}
}

func closeDebugLogs(sink *debuglog.Sink, sourceSinks []*debuglog.Sink, groups []parser.SourceGroup, reports []tester.NodeReport, splitRes *exporter.SplitResult, debugMode bool) {
	if sink == nil || !sink.Enabled() {
		return
	}
	alive, retried, cancelled := 0, 0, 0
	for _, r := range reports {
		if r.Alive {
			alive++
		} else if r.FailureKind == "cancelled" {
			cancelled++
		}
		if r.Retried {
			retried++
		}
	}
	outDir := ""
	var csvFiles []string
	if splitRes != nil {
		outDir = redact.Text(splitRes.OutputDir)
		// 根日志逐份列出本次 CSV：debug 会自动打开这个目录，只给目录名容易让用户点错文件。
		for _, f := range splitRes.Files {
			if f.Err == nil && f.Rows > 0 {
				csvFiles = append(csvFiles, redact.Text(f.Path))
			}
		}
	}
	if err := sink.Close(debuglog.Summary{
		Total:     len(reports),
		Alive:     alive,
		Dead:      len(reports) - alive - cancelled,
		Cancelled: cancelled,
		Retried:   retried,
		CSVPath:   outDir,
		CSVFiles:  csvFiles,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[警告] 写入日志索引失败: %v\n", err)
	}
	byIndex := make(map[int]tester.NodeReport, len(reports))
	for _, report := range reports {
		byIndex[report.Index] = report
	}
	for i, child := range sourceSinks {
		if child == nil {
			continue
		}
		csvPath := ""
		if splitRes != nil && i < len(splitRes.Files) && splitRes.Files[i].Err == nil && splitRes.Files[i].Rows > 0 {
			csvPath = redact.Text(splitRes.Files[i].Path)
		}
		summary := debuglog.Summary{Total: len(groups[i].Entries), CSVPath: csvPath}
		for _, entry := range groups[i].Entries {
			if report, ok := byIndex[entry.Index]; ok {
				if report.Alive {
					summary.Alive++
				} else if report.FailureKind == "cancelled" {
					summary.Cancelled++
				}
				if report.Retried {
					summary.Retried++
				}
			}
		}
		summary.Dead = summary.Total - summary.Alive - summary.Cancelled
		if err := child.Close(summary); err != nil {
			fmt.Fprintf(os.Stderr, "[警告] 写入来源日志摘要失败: %v\n", err)
		}
		fmt.Printf("[日志] 来源日志: %s\n", child.RunDir())
	}
	if debugMode {
		sink.OpenRunDir()
	}
	fmt.Printf("[日志] 本次运行日志已写入: %s\n", sink.RunDir())
}

// deadReasonBucket 把一次失败归到「失败分布」里的展示分类。
// 分类来自 tester 产出的稳定枚举，这里只做枚举 → 标签的映射：
// 不再对中文文案做子串匹配（旧实现按 contains("超时") 先命中，导致 QUIC 分支永远不可达）。
func deadReasonBucket(r tester.NodeReport) string {
	switch r.FailureKind {
	case "parse":
		return "解析失败"
	case "budget":
		return "预算耗尽"
	case "cancelled":
		return "已取消"
	}
	switch r.FailureReason {
	case tester.ReasonAuth:
		return "认证失败"
	case tester.ReasonTimeout:
		return "超时"
	case tester.ReasonDNS:
		return "DNS无结果"
	case tester.ReasonTLS:
		return "握手/TLS"
	case tester.ReasonRefused:
		return "连接拒绝"
	case tester.ReasonReset:
		return "连接重置"
	case tester.ReasonClosed:
		return "提前关闭"
	case tester.ReasonQUIC:
		return "QUIC失败"
	case tester.ReasonIPv6Disabled:
		return "IPv6禁用"
	}
	return "其他"
}

// maxDeadBuckets 是「失败分布」里逐项列出的分类上限，其余合并成「其余 N」。
const maxDeadBuckets = 4

func printRunSummaryWithOptions(reports []tester.NodeReport, elapsed time.Duration, speedEnabled bool) {
	if len(reports) == 0 {
		return
	}
	alive, bwPos, zeroAlive, speedFailed, retried, truncated, cancelled := 0, 0, 0, 0, 0, 0, 0
	deadBuckets := make(map[string]int)
	for _, r := range reports {
		if r.Retried {
			retried++
		}
		if r.Truncated {
			truncated++
		}
		if r.Alive {
			alive++
			if r.SpeedFailed {
				speedFailed++
			}
			if r.BandwidthMBps > 0 {
				bwPos++
			} else {
				zeroAlive++
			}
			continue
		}
		if r.FailureKind == "cancelled" {
			cancelled++
		} else {
			deadBuckets[deadReasonBucket(r)]++
		}
	}
	dead := len(reports) - alive - cancelled
	if speedEnabled {
		fmt.Printf("[汇总] 共 %d 行：存活 %d（带宽>0 %d，零带宽 %d", len(reports), alive, bwPos, zeroAlive)
		if speedFailed > 0 {
			fmt.Printf("，测速失败 %d", speedFailed)
		}
		fmt.Printf("）、不可达 %d、重测 %d", dead, retried)
	} else {
		fmt.Printf("[汇总] 共 %d 行：存活 %d（未测速）、不可达 %d、重测 %d", len(reports), alive, dead, retried)
	}
	if cancelled > 0 {
		fmt.Printf("、已取消 %d", cancelled)
	}
	if truncated > 0 {
		fmt.Printf("、预算截断 %d", truncated)
	}
	fmt.Printf("（含预检总用时 %.1fs）\n", elapsed.Seconds())
	if dead > 0 {
		type kv struct {
			k string
			v int
		}
		items := make([]kv, 0, len(deadBuckets))
		for k, v := range deadBuckets {
			items = append(items, kv{k: k, v: v})
		}
		slices.SortFunc(items, func(a, b kv) int {
			if a.v != b.v {
				return b.v - a.v
			}
			return strings.Compare(a.k, b.k)
		})
		parts := make([]string, 0, min(maxDeadBuckets, len(items)))
		for i := 0; i < len(items) && i < maxDeadBuckets; i++ {
			parts = append(parts, fmt.Sprintf("%s %d", items[i].k, items[i].v))
		}
		if len(items) > maxDeadBuckets {
			rest := 0
			for _, it := range items[maxDeadBuckets:] {
				rest += it.v
			}
			parts = append(parts, fmt.Sprintf("其余 %d", rest))
		}
		fmt.Printf("[失败分布] %s\n", strings.Join(parts, " / "))
	}
}
