package exporter

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/tester"
	"github.com/antryx/nodechecker/internal/unlock"
	"github.com/biter777/countries"
)

var unsafeFileNameChars = strings.NewReplacer(
	`\`, "_", "/", "_", ":", "_", "*", "_", "?", "_", `"`, "_", "<", "_", ">", "_", "|", "_",
)

// SanitizeSourceName 把订阅别名 / 域名整理成安全的文件名片段
func SanitizeSourceName(name string) string {
	n := strings.TrimSpace(name)
	if n == "" {
		return "source"
	}
	n = unsafeFileNameChars.Replace(n)
	n = strings.Join(strings.Fields(n), "_")
	n = strings.Trim(n, "._-")
	// 限制长度，避免 Windows 路径超长
	if r := []rune(n); len(r) > 60 {
		n = string(r[:60])
	}
	if n == "" {
		return "source"
	}
	// Windows 将设备名（包括带扩展名的形式）视为保留名。
	base := strings.ToUpper(strings.TrimRight(strings.SplitN(n, ".", 2)[0], " "))
	reserved := base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || base == "CONIN$" || base == "CONOUT$"
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9' {
		reserved = true
	}
	if reserved {
		n = "_" + n
	}
	return n
}

// WriteCSVToPath 把指定节点集合写入指定路径的 CSV（用于按订阅源拆分导出）
func WriteCSVToPath(cfg *config.Config, reports []tester.NodeReport, outPath string) (string, error) {
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", fmt.Errorf("创建输出目录失败: %w", err)
		}
	}

	f, err := os.CreateTemp(filepath.Dir(outPath), ".node-checker-*.tmp")
	if err != nil {
		return "", fmt.Errorf("创建 CSV 临时文件失败: %w", err)
	}
	tempPath := f.Name()
	defer func() { _ = f.Close(); _ = os.Remove(tempPath) }()

	if cfg.Output.UTF8BOM {
		if _, err := f.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
			return "", fmt.Errorf("写入 UTF-8 BOM 失败: %w", err)
		}
	}

	// 风险/归属类（核心归属、接入用途、IP标签）固定排在「地区」右侧，
	// 其余媒体解锁列保持配置顺序（Go 的 init 按文件名执行，注册顺序不等于用户意图顺序）
	var riskPlatforms, mediaPlatforms []unlock.PlatformDef
	seenPID := make(map[string]struct{}, len(cfg.Unlock.Platforms))
	for _, pid := range tester.ActivePlatformIDs(cfg) {
		def, ok := unlock.GetPlatform(pid)
		if !ok {
			continue
		}
		if _, dup := seenPID[def.ID]; dup {
			continue // 配置里重复写同一平台（含别名与大小写）时不重复出列
		}
		seenPID[def.ID] = struct{}{}
		if def.Category == unlock.CategoryRisk {
			riskPlatforms = append(riskPlatforms, def)
		} else {
			mediaPlatforms = append(mediaPlatforms, def)
		}
	}
	activePlatforms := append(riskPlatforms, mediaPlatforms...)

	headers := []string{"节点"}
	if cfg.Output.IncludeTypeColumn {
		headers = append(headers, "协议")
	}
	if cfg.Output.IncludeServerColumn {
		headers = append(headers, "入口地址")
	}
	headers = append(headers,
		"带宽(MB/s)",
		"TTFB(ms)",
		"P95(ms)",
		"地区",
	)
	if cfg.Output.IncludeIPColumn {
		headers = append(headers, "落地IP")
	}
	for _, p := range activePlatforms {
		headers = append(headers, p.ColumnName)
	}
	if cfg.Output.IncludeStatusColumn {
		headers = append(headers, "状态备注")
	}

	w := csv.NewWriter(f)
	if err := w.Write(headers); err != nil {
		return "", fmt.Errorf("写入 CSV 表头失败: %w", err)
	}

	for _, rep := range reports {
		row := []string{safeCSVText(rep.Name)}
		if cfg.Output.IncludeTypeColumn {
			row = append(row, safeCSVText(rep.Type))
		}
		if cfg.Output.IncludeServerColumn {
			row = append(row, safeCSVText(emptyDash(rep.Server)))
		}
		p95 := "-"
		if rep.P95Samples >= 20 {
			p95 = fmt.Sprintf("%.0f", rep.P95Ms)
		}
		row = append(row,
			fmt.Sprintf("%.2f", rep.BandwidthMBps),
			fmt.Sprintf("%.0f", rep.TTFBMs),
			p95,
			safeCSVText(formatRegion(rep.Region)),
		)
		if cfg.Output.IncludeIPColumn {
			row = append(row, safeCSVText(emptyDash(rep.LandingIP)))
		}
		for _, p := range activePlatforms {
			// 节点本身不可达时，所有解锁项都是「没测」，一律填 -
			// 绝不能填 ×：× 的语义是「该平台封锁了它」，而节点连不上时
			// 我们根本没发出过探测请求，填 × 属于把「没测」误报成「被封」。
			if !rep.Alive || formatRegion(rep.Region) == "-" {
				row = append(row, "-")
				continue
			}
			res, exists := rep.Unlocks[p.ID]
			if !exists {
				row = append(row, "-") // 未检测到结果不是锁区
				continue
			}
			row = append(row, safeCSVText(res.FormatCellWithRegion(cfg.Output.UnlockedSymbol, cfg.Output.LockedSymbol, cfg.Output.ShowUnlockRegion)))
		}
		if cfg.Output.IncludeStatusColumn {
			if rep.Alive {
				status := formatAliveStatus(rep, riskPlatforms, mediaPlatforms, cfg.Output.UnlockedSymbol, cfg.Output.LockedSymbol)
				row = append(row, safeCSVText(status))
			} else {
				row = append(row, safeCSVText(emptyDash(rep.ErrorMsg)))
			}
		}

		if err := w.Write(row); err != nil {
			return "", fmt.Errorf("写入节点记录失败: %w", err)
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return "", fmt.Errorf("刷新 CSV 缓冲区失败: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("关闭 CSV 文件失败: %w", err)
	}
	if err := os.Rename(tempPath, outPath); err != nil {
		return "", fmt.Errorf("替换 CSV 文件失败: %w", err)
	}
	return outPath, nil
}

// formatAliveStatus 生成存活节点的「状态备注」：
// 除了预算截断与测速失败，还把「正常但一片 -」按 超时 / 风控 / 请求失败 / 证据不足 汇总说明，
// 并在 IP 情报列为 - 或 未知（如共享出口触发 ip-api 限流）时标明 IP情报未确认，避免把「没测出来」误读成「一切正常」。
func formatAliveStatus(rep tester.NodeReport, riskPlatforms, mediaPlatforms []unlock.PlatformDef, unlockedSym, lockedSym string) string {
	var parts []string
	// 预算截断的节点仍是「正常」，但带宽/解锁可能是没测完，必须说清楚，免得被当成节点慢；
	// 截断本身已解释后续缺失，不再叠加解锁未确认计数。
	if rep.Truncated {
		stage := rep.TruncatedStage
		if stage == "" {
			stage = "后续阶段"
		}
		parts = append(parts, "超出单节点总预算："+stage+"未完成")
	} else {
		if rep.SpeedFailed {
			parts = append(parts, "测速失败/带宽为0")
		}
		if formatRegion(rep.Region) == "-" {
			// 与上方单元格写出规则一致：落地地区未识别时所有平台列强制为 -，不拿旧 Unlocks 误报已确认。
			if len(rep.Unlocks) > 0 {
				parts = append(parts, "落地地区未识别，解锁列未确认")
			}
		} else {
			total, uncertain := 0, 0
			counts := map[string]int{}
			for _, p := range mediaPlatforms {
				res, ok := rep.Unlocks[p.ID]
				if !ok {
					continue
				}
				total++
				if cat := res.UncertainCategory(); cat != "" {
					uncertain++
					counts[cat]++
				}
			}
			if uncertain > 0 && total > 0 {
				var sb strings.Builder
				fmt.Fprintf(&sb, "解锁未确认 %d/%d：", uncertain, total)
				first := true
				for _, cat := range []string{"超时", "风控", "请求失败", "证据不足"} {
					if n := counts[cat]; n > 0 {
						if !first {
							sb.WriteByte(' ')
						}
						first = false
						fmt.Fprintf(&sb, "%s%d", cat, n)
					}
				}
				parts = append(parts, sb.String())
			}
			for _, p := range riskPlatforms {
				res, ok := rep.Unlocks[p.ID]
				if !ok {
					continue
				}
				if cell := res.FormatCell(unlockedSym, lockedSym); cell == "-" || cell == "未知" {
					parts = append(parts, "IP情报未确认")
					break
				}
			}
		}
	}
	if len(parts) == 0 {
		return "正常"
	}
	return "正常（" + strings.Join(parts, "；") + "）"
}

// 防止外部输入在 Excel/WPS 中被当成公式；单独的占位符不改变。
func safeCSVText(s string) string {
	if s == "" || s == "-" {
		return s
	}
	if s[0] == '\t' || s[0] == '\r' || s[0] == '\n' {
		return "'" + s
	}
	trimmed := strings.TrimLeftFunc(s, unicode.IsSpace)
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + s
	}
	return s
}

func emptyDash(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	return s
}

// formatRegion 把两位国家码渲染成「🇺🇸 US」；无法识别的原样返回，空值返回 "-"
func formatRegion(code string) string {
	code = strings.TrimSpace(code)
	if code == "" {
		return "-"
	}
	c := countries.ByName(code)
	if c == countries.Unknown {
		return code
	}
	a2 := c.Alpha2()
	if len(a2) != 2 {
		return code
	}
	flag := []rune{rune(0x1F1E6) + rune(a2[0]-'A'), rune(0x1F1E6) + rune(a2[1]-'A')}
	return string(flag) + " " + a2
}
