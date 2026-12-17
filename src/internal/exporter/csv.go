package exporter

import (
	"encoding/csv"
	"fmt"
	"io"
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
	n = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, n)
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
	return writeCSVToPath(cfg, reports, outPath, false)
}

// noReplace 用于分源导出：先完整写入私有临时文件，再以硬链接原子创建目标，
// 存在同名文件时递增后缀重试；绝不回退到可能覆盖原文件的 Rename。
func writeCSVToPath(cfg *config.Config, reports []tester.NodeReport, outPath string, noReplace bool) (string, error) {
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

	// 风险/归属类（核心归属、接入用途、网段特征、匿名属性、滥用信号、核验覆盖等）固定排在「地区」右侧，
	// 其余媒体解锁列保持配置顺序（Go 的 init 按文件名执行，注册顺序不等于用户意图顺序）
	var riskPlatforms, mediaPlatforms []unlock.PlatformDef
	seenPID := make(map[string]struct{}, len(cfg.Unlock.Platforms))
	for _, pid := range unlock.ActivePlatformIDs(cfg.Unlock.Enabled, cfg.Unlock.Platforms) {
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
			// 注意：只有 !Alive 才代表「没测」。地区识别失败但节点存活时，解锁结果是真跑出来的，
			// 这里若一并填 -，等于把已经拿到的结论丢掉（此前就存在 formatRegion(rep.Region)=="-" 的额外条件）。
			optionalBlank := p.OptionalBlank
			if !rep.Alive {
				if optionalBlank {
					row = append(row, "")
				} else {
					row = append(row, "-")
				}
				continue
			}
			res, exists := rep.Unlocks[p.ID]
			if !exists {
				if optionalBlank {
					row = append(row, "")
				} else {
					row = append(row, "-") // 未检测到结果不是锁区
				}
				continue
			}
			row = append(row, safeCSVText(res.FormatCellWithRegion(cfg.Output.ShowUnlockRegion)))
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
	if noReplace {
		ext := filepath.Ext(outPath)
		base := strings.TrimSuffix(outPath, ext)
		for n := 1; n <= 10000; n++ {
			candidate := outPath
			if n > 1 {
				candidate = fmt.Sprintf("%s_%d%s", base, n, ext)
			}
			if err := os.Link(tempPath, candidate); err == nil {
				return candidate, nil
			} else if os.IsExist(err) {
				continue
			} else if copyErr := copyExclusive(tempPath, candidate); copyErr == nil {
				return candidate, nil
			} else if os.IsExist(copyErr) {
				continue
			} else {
				return "", fmt.Errorf("安全创建 CSV 失败: %w", copyErr)
			}
		}
		return "", fmt.Errorf("CSV 同名冲突次数过多")
	}

	// 新文件保留 CreateTemp 的 0600（及更严格 umask）；显式覆盖已有文件时
	// 沿用原权限，避免无意放宽原文件。Windows 的 Unix 权限位不适用。
	if info, statErr := os.Stat(outPath); statErr == nil {
		if err := os.Chmod(tempPath, info.Mode().Perm()); err != nil {
			return "", fmt.Errorf("设置 CSV 文件权限失败: %w", err)
		}
	}
	if err := os.Rename(tempPath, outPath); err != nil {
		return "", fmt.Errorf("替换 CSV 文件失败: %w", err)
	}
	return outPath, nil
}

// copyExclusive 供不支持硬链接的文件系统（FAT32/exFAT/SMB/部分 FUSE）安全创建不覆盖目标的文件。
func copyExclusive(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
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
