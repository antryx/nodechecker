package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/redact"
	"github.com/antryx/nodechecker/internal/unlock"
)

// probeSubscriptionsOnline 实拉每个订阅，报告 HTTP 状态、体积与可解析节点数（-validate -online）。
// 与运行时共用 parser 的拉取策略（超时/前置代理/UA/内网防护），所以结论就是运行时能看到的结果。
func probeSubscriptionsOnline(cfg *config.Config) int {
	if cfg == nil {
		fmt.Println("\n[在线校验] 配置加载失败，跳过在线校验。")
		return 1
	}
	subs := make([]string, 0, len(cfg.Inputs.Subscriptions))
	for _, raw := range cfg.Inputs.Subscriptions {
		if u := strings.TrimSpace(raw); u != "" {
			subs = append(subs, u)
		}
	}
	if len(subs) == 0 {
		fmt.Println("\n[在线校验] 配置里没有任何有效订阅链接，跳过。")
		return 0
	}
	fmt.Printf("\n[在线校验] 实拉 %d 个订阅（单次请求超时 %d 秒）…\n", len(subs), cfg.Inputs.SubTimeoutSec)
	results := make([]parser.ProbeResult, len(subs))
	sem := make(chan struct{}, min(4, len(subs)))
	var wg sync.WaitGroup
	for i, u := range subs {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, subURL string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = parser.ProbeSubscription(subURL, cfg.Inputs)
		}(i, u)
	}
	wg.Wait()
	failed, partial := 0, 0
	for i, u := range subs {
		res := results[i]
		if res.Err != nil {
			failed++
			fmt.Printf("  %d) ✗ %s\n     HTTP %d | %d 字节 | %s\n", i+1, redact.URL(u), res.StatusCode, res.Bytes, redact.Text(res.Err.Error()))
		} else if len(res.ProviderWarnings) > 0 {
			partial++
			fmt.Printf("  %d) ! %s\n     HTTP %d | %d 字节 | 解析出 %d 个节点（有效 %d，无效 %d）| 部分失败：provider 警告 %d 项\n", i+1, redact.URL(u), res.StatusCode, res.Bytes, res.Nodes, res.ValidNodes, res.InvalidNodes, len(res.ProviderWarnings))
		} else if res.InvalidNodes > 0 {
			fmt.Printf("  %d) √ %s\n     HTTP %d | %d 字节 | 解析出 %d 个节点（有效 %d，无效 %d）\n", i+1, redact.URL(u), res.StatusCode, res.Bytes, res.Nodes, res.ValidNodes, res.InvalidNodes)
		} else {
			fmt.Printf("  %d) √ %s\n     HTTP %d | %d 字节 | 解析出 %d 个节点\n", i+1, redact.URL(u), res.StatusCode, res.Bytes, res.Nodes)
		}
		for _, warning := range res.ProviderWarnings {
			fmt.Printf("     [警告] %s\n", redact.Text(warning))
		}
	}
	fmt.Println("--------------------------------------------------")
	if failed > 0 || partial > 0 {
		fmt.Printf(" 在线校验结果: %d/%d 个订阅不可用或部分失败（不可用 %d，部分失败 %d）\n", failed+partial, len(subs), failed, partial)
	} else {
		fmt.Printf(" 在线校验结果: %d 个订阅全部可用\n", len(subs))
	}
	fmt.Println("==================================================")
	return failed + partial
}

func splitCLIValues(value string) []string {
	var values []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			values = append(values, item)
		}
	}
	return values
}

func resolveConfigPath(flagVal string) string {
	if fileExists(flagVal) {
		return flagVal
	}
	// 若默认 config.yaml 在当前工作目录不存在，尝试查找可执行程序同级目录（方便 Windows 双击运行）
	if flagVal == "config.yaml" {
		if exe, err := os.Executable(); err == nil {
			exeCfg := filepath.Join(filepath.Dir(exe), "config.yaml")
			if fileExists(exeCfg) {
				return exeCfg
			}
		}
	} else if flagVal != "" {
		// 用户显式通过 -c 指定了不存在的文件，原样返回以便 Load 报出清晰错误
		return flagVal
	}
	return ""
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func exeName() string {
	if exe, err := os.Executable(); err == nil {
		return filepath.Base(exe)
	}
	return "node-checker-windows-amd64.exe" // 与发布包内文件名一致
}

func printPlatformCatalog() {
	defs := unlock.AllPlatformDefs()
	fmt.Printf("公开内置 IP 情报检测器共 %d 项，每项对应 CSV 一列。\n全部公开 ID 可在 config.yaml 的 unlock.platforms 中自由增删排序：\n\n",
		len(defs))
	fmt.Printf("%-18s %-14s %-12s\n", "配置 ID", "CSV 表头列名", "所属分类")
	fmt.Println(strings.Repeat("-", 48))
	for _, d := range defs {
		fmt.Printf("%-18s %-14s %-12s\n", d.ID, d.ColumnName, d.Category)
	}
}

func truncateConsoleName(s string, maxWidth int) string {
	runes := []rune(s)
	w := 0
	var out []rune
	for _, r := range runes {
		rw := 1
		if r > 127 {
			rw = 2
		}
		if w+rw > maxWidth-2 && len(runes) > len(out)+1 {
			out = append(out, '.', '.')
			break
		}
		out = append(out, r)
		w += rw
	}
	return string(out)
}
