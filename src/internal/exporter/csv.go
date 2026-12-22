package exporter

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/redact"
	"github.com/antryx/nodechecker/internal/tester"
	"github.com/antryx/nodechecker/internal/unlock"
	"github.com/biter777/countries"
)

const (
	maxSourceNameBytes = 180
	maxFileNameBytes   = 255
)

var unsafeFileNameChars = strings.NewReplacer(
	`\`, "_", "/", "_", ":", "_", "*", "_", "?", "_", `"`, "_", "<", "_", ">", "_", "|", "_",
)

func clipUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	total := 0
	for i, r := range s {
		n := utf8.RuneLen(r)
		if n < 0 {
			n = 1
		}
		if total+n > maxBytes {
			return s[:i]
		}
		total += n
	}
	return s
}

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
	// 限制字符数与 UTF-8 字节数：预留时间戳、冲突后缀与扩展名空间，
	// 避免 4 字节 Unicode 字符拼接后超出常见文件系统的 255 字节单段上限。
	if r := []rune(n); len(r) > 60 {
		n = string(r[:60])
	}
	n = strings.Trim(clipUTF8Bytes(n, maxSourceNameBytes), "._-")
	if n == "" {
		return "source"
	}
	// Windows 将设备名（包括带扩展名及上标数字 ¹/²/³ 形式）视为保留名。
	if config.IsWindowsReservedName(n) {
		n = "_" + n
	}
	return n
}

// WriteCSVToPath 把指定节点集合写入指定路径的 CSV（用于按订阅源拆分导出）
func WriteCSVToPath(cfg *config.Config, reports []tester.NodeReport, outPath string) (string, error) {
	return writeCSVToPath(cfg, reports, outPath, false)
}

// noReplace 用于分源导出：先完整写入私有临时文件，再以硬链接原子创建目标；
// 不支持硬链接的文件系统会回退到 O_EXCL 独占复制（仍不覆盖旧文件，但不承诺对并发读取方原子可见）。
// 绝不回退到可能覆盖原文件的 Rename。
func writeCSVToPath(cfg *config.Config, reports []tester.NodeReport, outPath string, noReplace bool) (string, error) {
	if len(filepath.Base(outPath)) > maxFileNameBytes {
		return "", fmt.Errorf("输出文件名超出文件系统单段上限（%d 字节）", maxFileNameBytes)
	}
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

	// 风险/归属类（核心归属、接入用途、网段特征、匿名属性、滥用信号等）排在地理基础列
	// （「地区」及可选的「落地IP」）之后、媒体解锁列之前（Go 的 init 按文件名执行，注册顺序不等于用户意图顺序）。
	var riskPlatforms, mediaPlatforms []unlock.PlatformDef
	seenPID := make(map[string]struct{}, len(cfg.Unlock.Platforms))
	for _, pid := range unlock.ActivePlatformIDs(cfg.Unlock.Enabled, cfg.Unlock.Platforms) {
		def, ok := unlock.GetPlatform(pid)
		if !ok {
			continue
		}
		if _, dup := seenPID[def.ID]; dup {
			continue // 同一正式 ID 重复出现（含大小写变化）时不重复出列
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
		if rep.P95Samples >= tester.MinP95Samples {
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
			// 对可选留空列，跳过或情报不可用占位（""、"-"、"未知"）也统一输出为空单元格，保留真实值。
			if optionalBlank && res.Status != unlock.StatusUnlocked && res.Status != unlock.StatusLocked {
				if raw := strings.TrimSpace(res.RawValue); raw == "" || raw == "-" || raw == "未知" {
					row = append(row, "")
					continue
				}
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
			if len(filepath.Base(candidate)) > maxFileNameBytes {
				return "", fmt.Errorf("输出文件名超出文件系统单段上限（%d 字节）", maxFileNameBytes)
			}
			if err := os.Link(tempPath, candidate); err == nil {
				return candidate, nil
			} else if os.IsExist(err) {
				continue
			} else if copyErr := copyExclusive(tempPath, candidate); copyErr == nil {
				fmt.Fprintf(os.Stderr, "[提示] 目标文件系统不支持硬链接，已回退为非原子独占复制（不会覆盖旧文件）: %s\n", redact.Text(filepath.Base(candidate)))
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

// copyExclusive 供不支持硬链接的文件系统（FAT32/exFAT/SMB/部分 FUSE）以 O_EXCL 不覆盖地创建目标文件。
// 注意：O_EXCL 仅保证不覆盖旧文件，不保证复制期间对并发读取方原子可见；写/关失败会尽力删除半成品。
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

// 防止外部输入在 Excel/WPS 中被当成公式，并隐藏嵌在名称等文本中的凭据。
// 节点名、协议、入口和落地 IP 等普通数据保持原样；单独的占位符不改变。
func safeCSVText(s string) string {
	if s == "" || s == "-" {
		return s
	}
	s = redact.Text(s)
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
