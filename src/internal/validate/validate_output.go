package validate

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/redact"
	"github.com/antryx/nodechecker/internal/unlock"
)

func checkUnlock(res *Result, cfg *config.Config) {
	u := cfg.Unlock
	// timeout_sec / retries 的安全上限必须无条件校验：运行时是硬报错（见 main.go），
	// 只在启用时校验会让「关闭情报检测 + 超限」在 -validate 放行、正式运行时退出。
	// 平台清单校验与调优警告仍随 Enabled 门控。
	if u.TimeoutSec > config.MaxNodeTimeoutSec {
		res.add(LevelError, "unlock.timeout_sec", fmt.Sprintf("单平台超时超出 64 位时长上限（%d 秒）", u.TimeoutSec),
			fmt.Sprintf("请不超过 %d 秒，避免 time.Duration 换算回绕", config.MaxNodeTimeoutSec))
	}
	if int64(u.Retries) > config.MaxUnlockRetries {
		res.add(LevelError, "unlock.retries", fmt.Sprintf("重试次数超出安全退避范围（%d）", u.Retries),
			fmt.Sprintf("请不超过 %d，避免重试计数或退避时间溢出", config.MaxUnlockRetries))
	}
	if !u.Enabled {
		res.add(LevelInfo, "unlock.enabled", "已关闭 IP 情报检测，CSV 中不会有任何 ip_* 列", "除非只关心带宽，否则建议开启")
		return
	}
	platforms := u.Platforms
	if len(platforms) == 0 {
		res.add(LevelError, "unlock.platforms", "未列出任何平台 ID", "至少填写一个平台 ID（公开可用 ID 见 config.yaml 的 unlock.platforms）")
	}
	seen := map[string]int{}
	for i, pid := range platforms {
		field := quotedIndexField("unlock.platforms", i)
		trimmed := strings.TrimSpace(pid)
		if trimmed == "" {
			res.add(LevelWarn, field, "存在空白平台项", "删除该行")
			continue
		}
		def, ok := unlock.GetPlatform(trimmed)
		if !ok {
			res.add(LevelError, field, fmt.Sprintf("未知平台 ID: %q", trimmed), suggestPlatform(trimmed))
			continue
		}
		if n, dup := seen[def.ID]; dup {
			res.add(LevelWarn, field, fmt.Sprintf("平台 %q 重复出现（第 %d 项已存在）", def.ID, n+1),
				"CSV 只输出一列（按规范化 ID 去重），删掉其中一个以免误解")
		} else {
			seen[def.ID] = i
		}
		if def.Category == unlock.CategoryRisk {
			res.add(LevelInfo, field, fmt.Sprintf("检测项 %q 依赖外部 IP 情报服务", def.ID), "只关心带宽时可整体关闭 unlock")
		}
	}
	if u.Concurrent > 16 {
		res.add(LevelWarn, "unlock.concurrent", fmt.Sprintf("单节点内并发检测项过多（%d）", u.Concurrent), "过大会触发外部 IP 情报源限流，建议 4~8")
	}
	if u.TimeoutSec > 25 {
		res.add(LevelWarn, "unlock.timeout_sec", fmt.Sprintf("单平台超时过长（%d 秒）", u.TimeoutSec), "IP 情报是「短请求」，10 秒足够；过长只会让死节点拖慢整体")
	}
	if u.Retries > 3 {
		res.add(LevelWarn, "unlock.retries", fmt.Sprintf("重试次数过多（%d）", u.Retries), "配合全平台检测会产生大量冗余请求，建议 1~2")
	}
}

// Windows drive letters may contain exactly one colon at position 1. Other
// colons and control characters are invalid in Windows file paths.
func hasInvalidWindowsPathChars(path string) bool {
	for i, r := range path {
		if r < 0x20 || strings.ContainsRune(`*?"<>|`, r) {
			return true
		}
		if r == ':' && !(i == 1 && ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z'))) {
			return true
		}
	}
	return false
}

func checkOutput(res *Result, cfg *config.Config) {
	// 已删除的 CSV 可选列：旧配置仍可解析，但值被忽略，这里给出提示。
	if cfg.Output.LegacyServerCol != nil {
		res.add(LevelWarn, "output.include_server_column", "该列已删除，此配置项被忽略", "可从 config.yaml 中删除这一行")
	}
	if cfg.Output.LegacyIPCol != nil {
		res.add(LevelWarn, "output.include_ip_column", "该列已删除，此配置项被忽略", "可从 config.yaml 中删除这一行")
	}
	o := cfg.Output
	field := "output.csv_file"

	if of := strings.TrimSpace(o.CSVFile); of == "" {
		res.add(LevelError, field, "输出文件名为空", "填写如 result.csv 或 result_{time}.csv")
	} else {
		staticDir := filepath.Dir(of)
		if staticDir != "." && staticDir != "" && !strings.Contains(staticDir, "{time}") && !strings.Contains(staticDir, "{source}") {
			if info, err := os.Stat(staticDir); err != nil {
				if os.IsNotExist(err) {
					res.add(LevelWarn, field, fmt.Sprintf("输出目录 %s 不存在（程序会自动创建）", staticDir), "若希望改写请在 config.yaml 里调整路径")
				} else {
					res.add(LevelWarn, field, fmt.Sprintf("无法访问输出目录 %s: %v", staticDir, err), "请检查目录权限或路径")
				}
			} else if !info.IsDir() {
				res.add(LevelError, field, fmt.Sprintf("输出目录路径 %s 已存在且不是目录", staticDir), "请删除同名文件或改用其他目录")
			}
		}
		if hasInvalidWindowsPathChars(of) {
			level := LevelError
			// A colon or non-NUL control character may be a valid Unix path.
			// Retain the existing cross-platform errors for * ? " < > |.
			if runtime.GOOS != "windows" && !strings.ContainsRune(of, 0) && !strings.ContainsAny(of, `*?"<>|`) {
				level = LevelWarn
			}
			res.add(level, field, fmt.Sprintf("输出文件名包含 Windows 非法字符: %q", of), "Windows 路径仅允许盘符后的冒号，文件名不能包含控制字符或 * ? \" < > |")
		}
		if !strings.HasSuffix(strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(of, "{time}", "x"), "{source}", "x")), ".csv") {
			res.add(LevelInfo, field, "输出文件后缀不是 .csv", "Excel / WPS 主要通过后缀识别文件类型，建议保持 .csv")
		}
	}
	for key, alias := range cfg.Inputs.SourceNames {
		if strings.TrimSpace(alias) == "" {
			res.add(LevelWarn, "inputs.source_names", fmt.Sprintf("来源别名 %q 的值为空", redact.Source(key)), "填写一个易读的名字，如 机场A")
		}
	}

	if !o.UTF8BOM {
		res.add(LevelWarn, "output.utf8_bom", "已关闭 UTF-8 BOM，Windows 下用 Excel 双击打开很可能中文乱码", "保持 utf8_bom: true")
	}
}

func checkAdvanced(res *Result, cfg *config.Config) {
	a := cfg.Advanced

	// 已删除的诊断/进度条配置键：旧配置仍可解析，但值被忽略。
	if a.LegacyDebug != nil {
		res.add(LevelWarn, "advanced.debug", "该配置项已删除，此值被忽略", "需要详细诊断请用命令行 -debug；只想留崩溃堆栈与失败明细请开 advanced.logs.enabled")
	}
	if a.ProgressBar.LegacyEnabled != nil {
		res.add(LevelWarn, "advanced.progress_bar.enabled", "该配置项已删除，此值被忽略", "关闭进度条请用命令行 -no-progress")
	}
	if a.ProgressBar.LegacyUseColor != nil {
		res.add(LevelWarn, "advanced.progress_bar.use_color", "该配置项已删除，此值被忽略", "关闭彩色输出请用命令行 -no-color")
	}

	if a.Retry.Enabled {
	} else {
		res.add(LevelInfo, "advanced.retry.enabled", "未启用失败自动重测，偶发抖动会被如实记为 0 分",
			"开启后可以显著减少「明明能用却显示不通」的误判")
	}

	if a.Debug {
		res.add(LevelInfo, "advanced.debug",
			"详细诊断已开启：逐节点链路与失败明细都会落盘",
			"等价于命令行 -debug；仅在排查问题时开启，日常跑测会明显变慢并占用磁盘，日志含节点名与来源，分享前请脱敏")
	}

	if a.Logs.Enabled {
		dir := strings.TrimSpace(a.Logs.Dir)
		if dir == "" {
			res.add(LevelWarn, "advanced.logs.dir", "日志目录为空（程序会回退到默认目录 logs）", "建议显式写 logs 或绝对路径")
		} else if hasInvalidWindowsPathChars(dir) {
			level := LevelError
			if runtime.GOOS != "windows" && !strings.ContainsRune(dir, 0) && !strings.ContainsAny(dir, `*?"<>|`) {
				level = LevelWarn
			}
			res.add(level, "advanced.logs.dir", fmt.Sprintf("日志目录包含 Windows 非法字符: %s", dir), "Windows 路径不能包含控制字符、* ? \" < > | 或盘符之外的 :")
		} else {
			if info, err := os.Stat(dir); err == nil && !info.IsDir() {
				res.add(LevelError, "advanced.logs.dir", "日志路径已存在且不是目录", "请选择一个目录")
			} // 静态校验不创建目录；写权限以实际运行结果为准。
		}
	}
}
