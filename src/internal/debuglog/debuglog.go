// Package debuglog 提供 -debug 诊断日志：panic 崩溃日志、异常节点的完整请求链路明细与失败节点汇总。
//
// 设计要点：
//   - panic 会先落盘再继续抛出（不吞掉、不改变程序原有行为）；
//   - 单个节点的详细请求链路写入独立文件，主 CSV 与终端输出完全不受影响；
//   - 目录按「来源桶 → 本次运行」两级组织：logs/<来源桶>/<时间戳>/，
//     程序级信息（运行摘要、panic、未归属节点）写入 logs/_runs/<时间戳>/，
//     这样每条订阅拥有自己的历史，删掉一条订阅只需删一个目录；
//   - 节点名称等用户输入经 redact 脱敏并剔除不安全字符后才进入文件名。
//
// 终端进度条由 progressbar 包负责，不在本包。
package debuglog

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/antryx/nodechecker/internal/redact"
)

// Options 崩溃日志配置
type Options struct {
	Enabled      bool
	Dir          string
	CapturePanic bool
	MaxLogLines  int
	Bucket       string // 已清理的来源桶名；空值表示程序级摘要目录（GlobalBucket）
	Version      string // 程序版本号（写入 env.txt 便于排查）
}

// Sink 崩溃日志写入器
type Sink struct {
	opts           Options
	runDir         string
	started        time.Time
	envOK          bool
	panicMu        sync.Mutex
	panicSaved     bool
	nodePanicCount int
	sources        map[int]*Sink // 仅在并发检测开始前设置，之后只读
	stats          *traceStats   // 父子 sink 共享同一份计数，便于结束时自检
}

var restrictDirACLFn = restrictDirACL

const maxSavedNodePanicStacks = 5

// GlobalBucket 是程序级日志的固定一级目录：没有归属来源的内容（启动阶段 panic、
// 运行摘要、未注册来源的节点链路）都落在这里，与「一条订阅一个目录」的桶并列。
const GlobalBucket = "_runs"

// traceStats 记录节点链路的写入情况。写入失败不再被静默丢弃：
// 调用方必须把错误交给 RecordTraceFailure，运行结束时由 TraceStats 汇总自检。
type traceStats struct {
	mu      sync.Mutex
	written map[int]struct{}
	errs    []string
}

func newTraceStats() *traceStats {
	return &traceStats{written: make(map[int]struct{})}
}

// RecordTraceFailure 记录一次节点链路写入失败（含节点序号与原因）。
func (s *Sink) RecordTraceFailure(index int, name string, err error) {
	if s == nil || err == nil {
		return
	}
	st := s.statsShared()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.errs = append(st.errs, fmt.Sprintf("#%03d %s: %s", index, clipRunes(redact.Text(name), 24), redact.Text(err.Error())))
}

// TraceStats 返回已成功写入链路的节点序号，以及写入失败清单。
func (s *Sink) TraceStats() (map[int]struct{}, []string) {
	if s == nil || s.stats == nil {
		return map[int]struct{}{}, nil
	}
	s.stats.mu.Lock()
	defer s.stats.mu.Unlock()
	written := make(map[int]struct{}, len(s.stats.written))
	for k := range s.stats.written {
		written[k] = struct{}{}
	}
	return written, append([]string(nil), s.stats.errs...)
}

// zeroTraceStats 是零值 Sink（未经 initAt 构造，仅测试可能触发）的兜底计数。
// 原先的惰性写入会在 WriteNodeTrace / RecordTraceFailure 并发调用时无锁写 s.stats。
var zeroTraceStats = newTraceStats()

func (s *Sink) statsShared() *traceStats {
	if s.stats != nil {
		return s.stats
	}
	return zeroTraceStats
}

// Init 初始化全局崩溃日志写入器（Enabled 为 false 时返回惰性对象，不创建任何目录）
func Init(opts Options) (*Sink, error) {
	return initAt(opts, time.Now())
}

// ensureDir 创建目录（已存在则跳过）并把权限收紧到 0o700，避免历史日志被同机其他用户读取。
func ensureDir(dir, kind string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建%s失败: %w", kind, err)
	}
	if err := restrictDirACLFn(dir); err != nil {
		warnIfACLError(dir, err)
		_ = os.Remove(dir)
		return fmt.Errorf("收紧%s权限失败: %w", kind, err)
	}
	return nil
}

// createRunDir 在桶目录下按「到分钟」的时间戳新建本次运行目录；
// 同一分钟重跑时追加 -2/-3，绝不复用已有目录，避免两次运行互相覆盖。
func createRunDir(parent string, started time.Time) (string, error) {
	base := started.Format("2006-01-02_1504")
	for n := 1; ; n++ {
		name := base
		if n > 1 {
			name = fmt.Sprintf("%s-%d", base, n)
		}
		dir := filepath.Join(parent, name)
		err := os.Mkdir(dir, 0o700)
		if os.IsExist(err) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("创建日志目录 %s 失败: %w", dir, err)
		}
		if err := restrictDirACLFn(dir); err != nil {
			warnIfACLError(dir, err)
			_ = os.Remove(dir)
			return "", fmt.Errorf("收紧日志目录权限失败: %w", err)
		}
		return dir, nil
	}
}

func initAt(opts Options, started time.Time) (*Sink, error) {
	if opts.MaxLogLines <= 0 {
		opts.MaxLogLines = 200
	}
	if strings.TrimSpace(opts.Dir) == "" {
		opts.Dir = "logs" // 与 config.DefaultLogDir 保持一致；调用方（main）正常都会传入已归一化的值
	}
	s := &Sink{opts: opts, started: started, stats: newTraceStats()}
	if !opts.Enabled {
		return s, nil
	}

	bucket := strings.TrimSpace(opts.Bucket)
	if bucket == "" {
		bucket = GlobalBucket
	}
	// 两级目录：根目录与来源桶长期存在，只在新建时收紧一次权限；
	// 时间目录每次新建，必须单独收紧。
	if err := ensureDir(opts.Dir, "日志根目录"); err != nil {
		return nil, err
	}
	bucketDir := filepath.Join(opts.Dir, bucket)
	if err := ensureDir(bucketDir, "来源日志目录"); err != nil {
		return nil, err
	}
	runDir, err := createRunDir(bucketDir, s.started)
	if err != nil {
		return nil, err
	}
	s.runDir = runDir

	envLines := []string{
		"# node-checker 运行环境",
		"",
		fmt.Sprintf("- 开始时间: %s", s.started.Format("2006-01-02 15:04:05 -07:00")),
	}
	if v := strings.TrimSpace(opts.Version); v != "" {
		envLines = append(envLines, fmt.Sprintf("- 程序版本: %s", v))
	}
	envLines = append(envLines,
		fmt.Sprintf("- 操作系统: %s / %s", runtime.GOOS, runtime.GOARCH),
		fmt.Sprintf("- CPU 核心数: %d", runtime.NumCPU()),
		fmt.Sprintf("- Go 运行时: %s", runtime.Version()),
		"- 工作目录: [已隐藏（保护隐私）]",
		"- 命令行: [已隐藏（防泄露订阅与凭据）]",
	)
	if err := os.WriteFile(filepath.Join(runDir, "env.txt"), []byte(strings.Join(envLines, "\n")+"\n"), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "[警告] 写入运行环境日志失败（%s）: %s\n", redact.Text(filepath.Base(runDir)), redact.Text(err.Error()))
	} else {
		s.envOK = true
	}

	return s, nil
}

// AddSource 为一个来源创建独立目录（logs/<桶名>/<时间戳>/）。必须在并发检测开始前调用。
func (s *Sink) AddSource(bucket string, indices []int) (*Sink, error) {
	if !s.Enabled() {
		return nil, nil
	}
	opts := s.opts
	opts.Bucket = bucket
	child, err := initAt(opts, s.started)
	if err != nil {
		return nil, err
	}
	// 子 sink 与父共享同一份写入计数：否则主流程只看得到根目录里的那几份链路。
	child.stats = s.statsShared()
	if s.sources == nil {
		s.sources = make(map[int]*Sink)
	}
	for _, index := range indices {
		s.sources[index] = child
	}
	return child, nil
}

// SourceForIndex 根据全局节点序号路由；未注册时保留在运行目录中。
func (s *Sink) SourceForIndex(index int) *Sink {
	if s != nil {
		if child := s.sources[index]; child != nil {
			return child
		}
	}
	return s
}

// WritePanic 把主流程 recover 到的致命 panic 值连同堆栈写入 panic.txt（调用方应随后重新 panic，保持原有行为不变）
func (s *Sink) WritePanic(recovered any) {
	if recovered == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "\n[崩溃] 程序发生未预期异常: %s\n", redact.Text(fmt.Sprint(recovered)))
	if s == nil || !s.opts.Enabled || !s.opts.CapturePanic || s.runDir == "" {
		fmt.Fprintln(os.Stderr, "[提示] 当前未启用崩溃日志（可用 -diagnostics 或 -debug 重新运行以保留完整堆栈）")
		return
	}
	path := filepath.Join(s.runDir, "panic.txt")
	s.panicMu.Lock()
	defer s.panicMu.Unlock()
	if s.panicSaved {
		fmt.Fprintf(os.Stderr, "[崩溃] panic.txt 已保存首个致命崩溃堆栈，本次堆栈已省略: %s\n", path)
		return
	}
	body := redact.Text(fmt.Sprintf("panic: %v\n\n%s\n", recovered, debug.Stack()))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "[崩溃] 写入崩溃日志失败: %s\n", redact.Text(err.Error()))
		return
	}
	s.panicSaved = true
	fmt.Fprintf(os.Stderr, "[崩溃] 详细堆栈已写入: %s\n", path)
}

// WriteNodePanic 记录单个节点内已恢复的异常，不占用主流程 panic.txt。
func (s *Sink) WriteNodePanic(index int, name string, recovered any) {
	if recovered == nil {
		return
	}
	safeName := clipRunes(redact.Text(name), 24)
	safeVal := redact.Text(fmt.Sprint(recovered))
	fmt.Fprintf(os.Stderr, "\n[崩溃] 节点 #%03d %s 发生已恢复内部异常: %s\n", index, safeName, safeVal)
	if s == nil || !s.opts.Enabled || !s.opts.CapturePanic || s.runDir == "" {
		return
	}
	target := s.SourceForIndex(index)
	if target == nil || !target.Enabled() {
		target = s
	}
	target.panicMu.Lock()
	defer target.panicMu.Unlock()
	target.nodePanicCount++
	path := filepath.Join(target.runDir, "node-panics.log")
	var body string
	if target.nodePanicCount <= maxSavedNodePanicStacks {
		body = redact.Text(fmt.Sprintf("=== #%03d %s panic: %v ===\n%s\n", index, name, recovered, debug.Stack()))
	} else {
		body = fmt.Sprintf("=== #%03d %s panic: %s（超过 %d 条，已省略堆栈）===\n", index, safeName, safeVal, maxSavedNodePanicStacks)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[崩溃] 写入节点异常日志失败: %s\n", redact.Text(err.Error()))
		return
	}
	_, writeErr := f.WriteString(body)
	closeErr := f.Close()
	if writeErr != nil {
		fmt.Fprintf(os.Stderr, "[崩溃] 写入节点异常日志失败: %s\n", redact.Text(writeErr.Error()))
	} else if closeErr != nil {
		fmt.Fprintf(os.Stderr, "[崩溃] 关闭节点异常日志失败: %s\n", redact.Text(closeErr.Error()))
	}
}

// Enabled 是否真正启用了落盘
func (s *Sink) Enabled() bool { return s != nil && s.opts.Enabled && s.runDir != "" }

// RunDir 当前运行对应的日志目录
func (s *Sink) RunDir() string {
	if s == nil {
		return ""
	}
	return s.runDir
}

// Close 在程序结束时补写 README.md（打开目录第一眼即可看到日志清单与反馈指引）
func (s *Sink) Close(summary Summary) error {
	if !s.Enabled() {
		return nil
	}
	csvLabel := "CSV 目录"
	if strings.EqualFold(filepath.Ext(strings.TrimSpace(summary.CSVPath)), ".csv") {
		csvLabel = "CSV 文件"
	}
	lines := []string{
		"# node-checker 运行日志",
		"",
		fmt.Sprintf("- 开始时间: %s", s.started.Format("2006-01-02 15:04:05")),
		fmt.Sprintf("- 结束时间: %s", time.Now().Format("2006-01-02 15:04:05")),
		fmt.Sprintf("- 总耗时: %s", time.Since(s.started).Round(time.Second)),
		fmt.Sprintf("- 输入节点: %d", summary.Total),
		fmt.Sprintf("- 可用节点: %d", summary.Alive),
		fmt.Sprintf("- 失败节点: %d", summary.Dead),
	}
	if summary.Cancelled > 0 {
		lines = append(lines, fmt.Sprintf("- 已取消节点: %d", summary.Cancelled))
	}
	lines = append(lines,
		fmt.Sprintf("- 自动重测节点: %d", summary.Retried),
		fmt.Sprintf("- %s: %s", csvLabel, summary.CSVPath),
		"",
	)
	if len(summary.CSVFiles) > 0 {
		lines = append(lines, "## 本次 CSV 文件", "")
		for _, f := range summary.CSVFiles {
			lines = append(lines, fmt.Sprintf("- `%s`", f))
		}
		lines = append(lines, "")
	}
	lines = append(lines, "## 目录说明", "")
	if s.envOK {
		lines = append(lines, "- `env.txt`：运行环境（版本、系统、CPU、Go 运行时；工作目录与命令行默认隐藏以保护隐私）")
	} else {
		lines = append(lines, "- `env.txt`：本次写入失败，未生成")
	}
	lines = append(lines,
		"- `failed-nodes.log`：失败节点明细（含逐阶段错误原因）",
		"- `node-traces/`：每个节点的执行链路（启用诊断日志时生成）；其中 kernel_logs 是进程级日志，可能混入其他节点。",
		"- `panic.txt`：仅在程序崩溃时生成",
	)
	// 程序级摘要目录里提示「各来源在哪儿」，避免用户在 _runs/ 里找不到某个订阅的链路。
	if filepath.Base(filepath.Dir(s.runDir)) == GlobalBucket {
		root := filepath.Base(filepath.Dir(filepath.Dir(s.runDir)))
		lines = append(lines, fmt.Sprintf("- 各来源的明细：`%s/<来源名>/%s/`（与本次运行同一时间戳）", root, filepath.Base(s.runDir)))
	}
	s.panicMu.Lock()
	hasNodePanics := s.nodePanicCount > 0
	s.panicMu.Unlock()
	if hasNodePanics {
		lines = append(lines, "- `node-panics.log`：单节点已恢复内部异常堆栈（不占用 `panic.txt`）")
	}
	lines = append(lines,
		"",
		"## 反馈问题时",
		"",
		"日志可能仍含节点、账号及本机路径信息，分享前请逐项检查并手动脱敏。",
	)
	if err := os.WriteFile(filepath.Join(s.runDir, "README.md"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return nil
}

// Summary 运行摘要（用于 README.md）
type Summary struct {
	Total     int
	Alive     int
	Dead      int
	Cancelled int // 未执行或被中断的节点，不计入失败节点
	Retried   int
	CSVPath   string
	// CSVFiles 本次实际写出的每一份 CSV（根日志用它替代「只给一个目录」，
	// 避免 debug 自动打开目录时用户点错文件）。
	CSVFiles []string
}

// NodeTrace 单个节点的完整执行链路记录
type NodeTrace struct {
	Index    int               `json:"index"`
	Name     string            `json:"name"`
	Type     string            `json:"type"`
	Server   string            `json:"server"`
	Source   string            `json:"source"`
	Attempts int               `json:"attempts"`
	Stages   []Stage           `json:"stages"`
	Kernel   []string          `json:"kernel_logs,omitempty"`
	Unlock   []UnlockTraceLine `json:"unlock,omitempty"`

	// LandingCountry 是落地 IP 识别出的 ISO-2 国家码，用于把 Gemini 页面自报
	// 地区（page_region）与落地地区对照，判断「页面地区异常」是出口 IP
	// 定位问题还是检测器解析问题。单独成组以保持上方字段的既有对齐。
	LandingCountry string `json:"landing_country,omitempty"`
	// LandingIP 是该节点测得的实际出口 IP，便于诊断日志与 CSV 按出口精确对账。
	LandingIP string `json:"landing_ip,omitempty"`
}

// Stage 单个阶段的耗时与结果
type Stage struct {
	Name    string  `json:"name"`
	Elapsed float64 `json:"elapsed_ms"`
	OK      bool    `json:"ok"`
	Detail  string  `json:"detail,omitempty"`
}

// UnlockTraceLine 单个解锁平台的检测结果
type UnlockTraceLine struct {
	Platform     string  `json:"platform"`
	Column       string  `json:"column"`
	Status       string  `json:"status"`
	Outcome      string  `json:"outcome,omitempty"`
	Reason       string  `json:"reason,omitempty"`
	Evidence     string  `json:"evidence,omitempty"`
	RegionSource string  `json:"region_source,omitempty"`
	Region       string  `json:"region,omitempty"`
	PageRegion   string  `json:"page_region,omitempty"`
	Note         string  `json:"note,omitempty"`
	Error        string  `json:"error,omitempty"`
	ElapsedMs    float64 `json:"elapsed_ms"`
}

var reUnsafeFileChars = strings.NewReplacer(
	"/", "_", "\\", "_", ":", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_", " ", "_",
)

func sanitizeTraceFileName(s string) string {
	s = reUnsafeFileChars.Replace(s)
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, s)
}

// WriteNodeTrace 把单节点执行链路写入 node-traces/ 目录（文件名带全局节点序号；多来源时不等于单份 CSV 的行号）
func (s *Sink) WriteNodeTrace(tr *NodeTrace) error {
	if !s.Enabled() || tr == nil {
		return nil
	}
	if child := s.SourceForIndex(tr.Index); child != s {
		return child.WriteNodeTrace(tr)
	}
	dir := filepath.Join(s.runDir, "node-traces")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name := fmt.Sprintf("%03d_%s", tr.Index, sanitizeTraceFileName(clipRunes(redact.Text(tr.Name), 40)))
	// 仅脱敏副本，避免修改并发使用的原始诊断对象。
	clean := *tr
	clean.Name, clean.Type, clean.Server, clean.Source = redact.Text(tr.Name), redact.Text(tr.Type), redact.Text(tr.Server), redact.Source(tr.Source)
	clean.Stages = append([]Stage(nil), tr.Stages...)
	for i := range clean.Stages {
		clean.Stages[i].Name = redact.Text(clean.Stages[i].Name)
		clean.Stages[i].Detail = redact.Text(clean.Stages[i].Detail)
	}
	clean.Unlock = append([]UnlockTraceLine(nil), tr.Unlock...)
	for i := range clean.Unlock {
		clean.Unlock[i].Error = redact.Text(clean.Unlock[i].Error)
		clean.Unlock[i].Reason = redact.Text(clean.Unlock[i].Reason)
		clean.Unlock[i].Note = redact.Text(clean.Unlock[i].Note)
		clean.Unlock[i].Evidence = redact.Text(clean.Unlock[i].Evidence)
		clean.Unlock[i].RegionSource = redact.Text(clean.Unlock[i].RegionSource)
		clean.Unlock[i].PageRegion = redact.Text(clean.Unlock[i].PageRegion)
	}
	keptKernel := trimKernelLogs(tr.Kernel, s.opts.MaxLogLines)
	if len(keptKernel) > 0 {
		clean.Kernel = make([]string, len(keptKernel))
		for i, line := range keptKernel {
			clean.Kernel[i] = redact.Text(line)
		}
	} else {
		clean.Kernel = nil
	}
	data, err := json.MarshalIndent(&clean, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), data, 0o600); err != nil {
		return err
	}
	st := s.statsShared()
	st.mu.Lock()
	st.written[tr.Index] = struct{}{}
	st.mu.Unlock()
	return nil
}

func isAttemptHeader(line string) bool {
	return strings.HasPrefix(line, "--- 第 ")
}

// trimKernelLogs 按上限选取保留窗口后再拷贝（避免先复制全量切片再截尾）。
// 若存在「--- 第 N 次尝试...」分组标题，尽量按组裁剪，避免留下无标题归属的孤立事件行；
// 仅剩 1 个槽位时优先保留实际事件行。
func trimKernelLogs(lines []string, maxLines int) []string {
	if len(lines) == 0 || maxLines <= 0 {
		return nil
	}
	if len(lines) <= maxLines {
		return lines
	}
	hasHeader := false
	for _, line := range lines {
		if isAttemptHeader(line) {
			hasHeader = true
			break
		}
	}
	if !hasHeader {
		return lines[len(lines)-maxLines:]
	}
	if maxLines == 1 {
		for i := len(lines) - 1; i >= 0; i-- {
			if !isAttemptHeader(lines[i]) {
				return lines[i : i+1]
			}
		}
		return lines[len(lines)-1:]
	}

	type group struct{ start, end int }
	var groups []group
	start := 0
	for i := 1; i < len(lines); i++ {
		if isAttemptHeader(lines[i]) {
			groups = append(groups, group{start: start, end: i})
			start = i
		}
	}
	groups = append(groups, group{start: start, end: len(lines)})

	rem := maxLines
	firstKept := len(groups)
	for i := len(groups) - 1; i >= 0; i-- {
		g := groups[i]
		n := g.end - g.start
		if n <= rem {
			firstKept = i
			rem -= n
			continue
		}
		if firstKept == len(groups) {
			// 最新一组本身超长：保留其尝试标题 + 末尾事件行（若组首并非标题则直接截尾）。
			if isAttemptHeader(lines[g.start]) {
				out := make([]string, 0, maxLines)
				out = append(out, lines[g.start])
				tailNeed := maxLines - 1
				out = append(out, lines[g.end-tailNeed:g.end]...)
				return out
			}
			return lines[g.end-maxLines : g.end]
		}
		// 更早的组放不下整组时直接舍弃，避免留下没有标题归属的孤立事件行。
		break
	}
	return lines[groups[firstKept].start:]
}

// AppendFailed 把失败节点追加到 failed-nodes.log（每轮一行，便于快速扫读）
func (s *Sink) AppendFailed(lines []string) error {
	if !s.Enabled() || len(lines) == 0 {
		return nil
	}
	path := filepath.Join(s.runDir, "failed-nodes.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(redact.Text(strings.Join(lines, "\n")) + "\n")
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// OpenRunDir 在资源管理器中打开本次运行日志目录（含 README.md 与全部 CSV 路径清单）。
func (s *Sink) OpenRunDir() {
	if !s.Enabled() {
		return
	}
	dir := s.runDir
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("explorer", dir)
	case "darwin":
		cmd = exec.Command("open", dir)
	default:
		return
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "[警告] 打开日志目录失败（%s）: %s\n", redact.Text(dir), redact.Text(err.Error()))
	}
}

// clipRunes 按 rune 数硬截断且不加省略号：用于日志文件名片段，文件名里不应出现「…」。
// （validate.truncateRunes 带省略号用于终端提示；progressbar.truncateDisplay 按显示宽度截断。）
func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
