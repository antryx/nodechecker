package exporter

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/redact"
	"github.com/antryx/nodechecker/internal/tester"
)

// SplitFile 一个订阅源对应的一份导出文件
type SplitFile struct {
	Label   string // 订阅源展示名（别名优先）
	Path    string // 生成的 CSV 路径
	Rows    int    // 导出行数（= 该来源的节点数，严格 1:1）
	Skipped string // 该来源没有节点时给出的说明
	Err     error
}

// SplitResult 拆分导出汇总
type SplitResult struct {
	Files      []SplitFile
	OutputDir  string // 拆分文件所在目录
	TotalFiles int
	// 以下两个计数用于区分「导出链路坏了」与「个别来源本来就没有节点」：
	// 前者是真错误（退出码非零），后者只提示、不否定其余来源的成功结果。
	WriteFailures int // CSV 写盘失败 / 输出路径冲突
	EmptySources  int // 来源拉取或解析失败、没有节点可导出
}

// WriteSplitBySource 按订阅源把结果拆成多份 CSV：每个订阅链接 / 本地文件各一份，
// 组内顺序与原始顺序严格一致，行数等于该来源解析出的节点数（不去重、不丢弃）。
func WriteSplitBySource(
	cfg *config.Config,
	groups []parser.SourceGroup,
	reports []tester.NodeReport,
) (*SplitResult, error) {
	return writeSplitBySourceAt(cfg, groups, reports, time.Now())
}

func writeSplitBySourceAt(cfg *config.Config, groups []parser.SourceGroup, reports []tester.NodeReport, now time.Time) (*SplitResult, error) {
	if len(groups) == 0 {
		return &SplitResult{}, nil
	}

	cleanSubdir, err := config.CleanSplitSubdir(cfg.Output.SplitSubdir)
	if err != nil {
		return nil, fmt.Errorf("output.split_subdir 无效: %w", err)
	}

	// 建立 全局序号 -> 报告 的索引，保证拆分时与总报表内容完全一致
	byIndex := make(map[int]tester.NodeReport, len(reports))
	for _, r := range reports {
		byIndex[r.Index] = r
	}

	// 以「未被替换过的原始模板」为准，才能识别用户是否显式写了 {source} / {time}
	rawTemplate := strings.TrimSpace(cfg.Output.CSVFile)
	if rawTemplate == "" {
		rawTemplate = config.DefaultCSVFile
	}
	ts := now.Format("20060102_150405")
	hasSourcePlaceholder := strings.Contains(rawTemplate, "{source}")

	// 分源导出的文件名默认自带时间戳：即使模板不含 {time}（例如 -o output/result.csv），
	// 也在最终文件名的扩展名前插入 _YYYYMMDD_HHMMSS，避免同目录重复跑覆盖旧 CSV。
	withDefaultTimestamp := func(name string) string {
		if strings.Contains(filepath.Base(name), ts) {
			return name
		}
		extName := filepath.Ext(name)
		return strings.TrimSuffix(name, extName) + "_" + ts + extName
	}

	templateWithTime := strings.ReplaceAll(rawTemplate, "{time}", ts)
	sourceInDir := strings.Contains(filepath.Dir(templateWithTime), "{source}")
	outDir := filepath.Dir(strings.ReplaceAll(templateWithTime, "{source}", "x"))
	if sourceInDir {
		prefix, _, _ := strings.Cut(templateWithTime, "{source}")
		outDir = filepath.Dir(prefix + "x")
	}
	extRaw := filepath.Ext(strings.ReplaceAll(rawTemplate, "{source}", "x"))
	hasTemplateExt := extRaw != "" && extRaw != "."
	ext := extRaw
	if !hasTemplateExt {
		ext = ".csv"
	}
	if cleanSubdir != "" && !sourceInDir {
		var rerr error
		outDir, rerr = resolveSplitSubdir(outDir, cleanSubdir)
		if rerr != nil {
			return nil, fmt.Errorf("output.split_subdir 越界: %w", rerr)
		}
	}

	res := &SplitResult{OutputDir: outDir}
	usedNames := map[string]bool{}
	nextSuffix := map[string]int{}
	inputIds := collectInputIdentities(groups)

	for _, g := range groups {
		label := g.Label()
		f := SplitFile{Label: label}

		sub := make([]tester.NodeReport, 0, len(g.Entries))
		for _, e := range g.Entries {
			if r, ok := byIndex[e.Index]; ok {
				sub = append(sub, r)
			} else {
				// 理论上不会发生：任务被取消时也可能缺少报告，这里补齐以保证 1:1
				sub = append(sub, tester.NodeReport{
					Index: e.Index, Name: e.Name, Type: e.Type, Server: e.Server,
					Source: e.Source, Region: "-", ErrorMsg: "任务已取消",
				})
			}
		}

		// 别名优先；未设置别名的订阅只取域名，避免文件名暴露路径或令牌。
		// 统一先经过 redact.Text，避免已登记敏感值原样进入文件名或终端摘要。
		fileLabel := label
		if g.Kind == "subscription" && strings.TrimSpace(g.Alias) == "" {
			fileLabel = "subscription"
			if u, err := url.Parse(g.Source); err == nil && u.Hostname() != "" {
				fileLabel = u.Hostname()
			}
		}
		base := SanitizeSourceName(redact.Text(fileLabel))
		baseKey := strings.ToLower(base)
		name := base
		// Windows 文件名不区分大小写，同时避免 A、A_2、A 的覆盖；按基础名缓存下次序号避免 O(n²)。
		if usedNames[baseKey] {
			n := nextSuffix[baseKey]
			if n < 2 {
				n = 2
			}
			for {
				candidate := fmt.Sprintf("%s_%d", base, n)
				n++
				if !usedNames[strings.ToLower(candidate)] {
					name = candidate
					nextSuffix[baseKey] = n
					break
				}
			}
		}
		usedNames[strings.ToLower(name)] = true

		finalizeName := func(raw string) string {
			if !hasTemplateExt {
				raw += ".csv"
			}
			return withDefaultTimestamp(raw)
		}

		fileName := fmt.Sprintf("%s%s", name, ext)
		if sourceInDir {
			resolved := strings.ReplaceAll(templateWithTime, "{source}", name)
			dir := filepath.Dir(resolved)
			if cleanSubdir != "" {
				var rerr error
				dir, rerr = resolveSplitSubdir(dir, cleanSubdir)
				if rerr != nil {
					f.Err = fmt.Errorf("output.split_subdir 越界: %w", rerr)
					res.Files = append(res.Files, f)
					continue
				}
			}
			f.Path = filepath.Join(dir, finalizeName(filepath.Base(resolved)))
		} else {
			if hasSourcePlaceholder {
				fileName = filepath.Base(strings.ReplaceAll(templateWithTime, "{source}", name))
				f.Path = filepath.Join(outDir, finalizeName(fileName))
			} else {
				f.Path = filepath.Join(outDir, withDefaultTimestamp(fileName))
			}
		}
		if len(filepath.Base(f.Path)) > maxFileNameBytes {
			f.Err = fmt.Errorf("输出文件名超出文件系统单段上限（%d 字节）", maxFileNameBytes)
			res.Files = append(res.Files, f)
			continue
		}

		if len(g.Entries) == 0 {
			f.Skipped = "该来源没有解析到节点"
			if g.Err != "" {
				f.Skipped = "解析失败: " + g.Err
			}
			if _, err := os.Stat(f.Path); err == nil {
				f.Skipped += "；同名旧 CSV 未更新，请勿当作本次结果"
			}
			res.Files = append(res.Files, f)
			continue
		}
		if conflictsWithInput(f.Path, inputIds) {
			f.Err = fmt.Errorf("输出路径与输入文件相同，已拒绝覆盖")
			res.Files = append(res.Files, f)
			continue
		}
		written, err := writeCSVToPath(cfg, sub, f.Path, true)
		if err != nil {
			f.Err = err
			res.Files = append(res.Files, f)
			continue
		}
		f.Path = written
		f.Rows = len(sub)
		res.TotalFiles++
		res.Files = append(res.Files, f)
	}

	for _, f := range res.Files {
		switch {
		case f.Err != nil:
			res.WriteFailures++
		case f.Skipped != "":
			res.EmptySources++
		}
	}
	// 真写盘错误必须失败；「来源为空 / 拉取失败」是可预期的降级：
	// 只要还有别的来源成功导出，就不该把整轮结果标记为失败（旧行为会让一份机场挂掉连带 9 份正常 CSV 变成退出码 1）。
	if res.WriteFailures > 0 {
		return res, fmt.Errorf("%d 个来源未能导出（CSV 写入失败；详见上方输出；旧 CSV 不代表本次结果）", res.WriteFailures)
	}
	if res.TotalFiles == 0 && res.EmptySources > 0 {
		return res, fmt.Errorf("%d 个来源均未解析到节点，没有可导出的 CSV", res.EmptySources)
	}
	return res, nil
}

func resolveSplitSubdir(baseDir, cleanSubdir string) (string, error) {
	if cleanSubdir == "" {
		return baseDir, nil
	}
	baseAbs, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	targetAbs, err := filepath.Abs(filepath.Join(baseAbs, cleanSubdir))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(baseAbs, targetAbs)
	if err != nil {
		return "", err
	}
	if rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("目标路径 %q 超出输出目录", cleanSubdir)
	}
	return filepath.Join(baseDir, cleanSubdir), nil
}

type inputIdentity struct {
	abs  string
	info os.FileInfo
}

func collectInputIdentities(groups []parser.SourceGroup) []inputIdentity {
	var out []inputIdentity
	for _, g := range groups {
		if g.Kind != "file" {
			continue
		}
		inAbs, _ := filepath.Abs(g.Source)
		info, err := os.Stat(g.Source)
		if err != nil {
			info = nil
		}
		out = append(out, inputIdentity{abs: filepath.Clean(inAbs), info: info})
	}
	return out
}

func conflictsWithInput(output string, inputs []inputIdentity) bool {
	if len(inputs) == 0 {
		return false
	}
	outAbs, _ := filepath.Abs(output)
	outClean := filepath.Clean(outAbs)
	outInfo, outErr := os.Stat(output)
	for _, in := range inputs {
		if strings.EqualFold(outClean, in.abs) {
			return true
		}
		if outErr == nil && in.info != nil && os.SameFile(outInfo, in.info) {
			return true
		}
	}
	return false
}

func summaryDisplayPath(outputDir, fullPath string) string {
	if outputDir != "" {
		if rel, err := filepath.Rel(outputDir, fullPath); err == nil && rel != "" && rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".." && !filepath.IsAbs(rel) {
			return rel
		}
		if filepath.Clean(filepath.Dir(fullPath)) != filepath.Clean(outputDir) {
			return fullPath
		}
	}
	return filepath.Base(fullPath)
}

// PrintSplitSummary 在终端打印拆分导出结果
func PrintSplitSummary(res *SplitResult) {
	if res == nil || len(res.Files) == 0 {
		return
	}
	fmt.Printf("[完成] %d 份 CSV → %s\n", res.TotalFiles, redact.Text(res.OutputDir))
	if res.EmptySources > 0 && res.TotalFiles > 0 {
		fmt.Printf("[提示] 另有 %d 个来源没有可用节点，已跳过（其余来源结果不受影响）\n", res.EmptySources)
	}
	for i, f := range res.Files {
		switch {
		case f.Err != nil:
			fmt.Printf("  %d) %s → 写入失败: %s\n", i+1, redact.Text(f.Label), redact.Text(f.Err.Error()))
		case f.Rows == 0:
			fmt.Printf("  %d) %s → %s\n", i+1, redact.Text(f.Label), redact.Text(f.Skipped))
		default:
			fmt.Printf("  %d) %s → %s（%d 行）\n", i+1, redact.Text(f.Label), redact.Text(summaryDisplayPath(res.OutputDir, f.Path)), f.Rows)
		}
	}
}
