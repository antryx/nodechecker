// Package debuglog 提供 -debug 诊断日志：panic 崩溃日志、异常节点的完整请求链路明细、
// 失败节点汇总以及随日志一同落盘的问题反馈模板（ISSUE_TEMPLATE.md）。
//
// 设计要点：
//   - panic 会先落盘再继续抛出（不吞掉、不改变程序原有行为）；
//   - 单个节点的详细请求链路写入独立文件，主 CSV 与终端输出完全不受影响；
//   - 所有文件按次写入 runDir/<时间戳>/，按订阅源再分子目录（AddSource）；
//   - 节点名称等用户输入经 redact 脱敏并剔除不安全字符后才进入文件名。
//
// 终端进度条由 progressbar 包负责，不在本包。
package debuglog

import (
	_ "embed"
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

//go:embed ISSUE_TEMPLATE.md
var issueTemplate string

// Options 崩溃日志配置
type Options struct {
	Enabled          bool
	Dir              string
	CapturePanic     bool
	CaptureNodeError bool
	MaxLogLines      int
	Prefix           string // 已清理的来源名；空值保持时间戳命名
	Version          string // 程序版本号（写入 env.txt 便于排查）
}

// Sink 崩溃日志写入器
type Sink struct {
	opts    Options
	runDir  string
	started time.Time
	once    sync.Once
	sources map[int]*Sink // 仅在并发检测开始前设置，之后只读
	stats   *traceStats   // 父子 sink 共享同一份计数，便于结束时自检
}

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
	st := s.statsOrNew()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.errs = append(st.errs, fmt.Sprintf("#%03d %s: %v", index, clipRunes(redact.Text(name), 24), err))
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

func (s *Sink) statsOrNew() *traceStats {
	if s.stats == nil {
		s.stats = newTraceStats()
	}
	return s.stats
}

// Init 初始化全局崩溃日志写入器（Enabled 为 false 时返回惰性对象，不创建任何目录）
func Init(opts Options) (*Sink, error) {
	return initAt(opts, time.Now())
}

func initAt(opts Options, started time.Time) (*Sink, error) {
	if opts.MaxLogLines <= 0 {
		opts.MaxLogLines = 200
	}
	if strings.TrimSpace(opts.Dir) == "" {
		opts.Dir = "crash-logs"
	}
	s := &Sink{opts: opts, started: started, stats: newTraceStats()}
	if !opts.Enabled {
		return s, nil
	}

	_, rootStatErr := os.Stat(opts.Dir)
	rootExisted := rootStatErr == nil
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("创建日志根目录失败: %w", err)
	}
	if !rootExisted {
		warnIfACLError(opts.Dir, restrictDirACL(opts.Dir))
	}
	base := s.started.Format("20060102_150405")
	if opts.Prefix != "" {
		base = opts.Prefix + "_" + base
	}
	var runDir string
	for n := 1; ; n++ {
		name := base
		if n > 1 {
			name = fmt.Sprintf("%s_%d", base, n)
		}
		runDir = filepath.Join(opts.Dir, name)
		err := os.Mkdir(runDir, 0o700)
		if os.IsExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("创建日志目录 %s 失败: %w", runDir, err)
		}
		break
	}
	warnIfACLError(runDir, restrictDirACL(runDir))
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
	_ = os.WriteFile(filepath.Join(runDir, "env.txt"), []byte(strings.Join(envLines, "\n")+"\n"), 0o600)

	if err := s.writeIssueTemplate(); err != nil {
		return nil, err
	}
	return s, nil
}

// AddSource 为一个来源创建独立目录。必须在并发检测开始前调用。
func (s *Sink) AddSource(prefix string, indices []int) (*Sink, error) {
	if !s.Enabled() {
		return nil, nil
	}
	opts := s.opts
	opts.Prefix = prefix
	child, err := initAt(opts, s.started)
	if err != nil {
		return nil, err
	}
	// 子 sink 与父共享同一份写入计数：否则主流程只看得到根目录里的那几份链路。
	child.stats = s.statsOrNew()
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

// WritePanic 把 recover 到的 panic 值连同堆栈写入 panic.txt（调用方应随后重新 panic，保持原有行为不变）
func (s *Sink) WritePanic(recovered any) {
	if recovered == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "\n[崩溃] 程序发生未预期异常: %s\n", redact.Text(fmt.Sprint(recovered)))
	if s == nil || !s.opts.Enabled || !s.opts.CapturePanic || s.runDir == "" {
		fmt.Fprintln(os.Stderr, "[提示] 当前未启用崩溃日志（可用 -crash-log 或 -debug 重新运行以保留完整堆栈）")
		return
	}
	path := filepath.Join(s.runDir, "panic.txt")
	s.once.Do(func() {
		body := redact.Text(fmt.Sprintf("panic: %v\n\n%s\n", recovered, debug.Stack()))
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "[崩溃] 写入崩溃日志失败: %s\n", redact.Text(err.Error()))
		} else {
			fmt.Fprintf(os.Stderr, "[崩溃] 详细堆栈已写入: %s\n", path)
		}
	})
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

// Close 在程序结束时补写 index.md（可在资源管理器中直接看到日志清单与反馈指引）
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
		fmt.Sprintf("- 自动重测节点: %d", summary.Retried),
		fmt.Sprintf("- %s: %s", csvLabel, summary.CSVPath),
		"",
	}
	if len(summary.CSVFiles) > 0 {
		lines = append(lines, "## 本次 CSV 文件", "")
		for _, f := range summary.CSVFiles {
			lines = append(lines, fmt.Sprintf("- `%s`", f))
		}
		lines = append(lines, "")
	}
	lines = append(lines,
		"## 目录说明",
		"",
		"- `env.txt`：运行环境（版本、系统、CPU、Go 运行时；工作目录与命令行默认隐藏以保护隐私）",
		"- `failed-nodes.log`：失败节点明细（含逐阶段错误原因）",
		"- `node-traces/`：每个节点的执行链路（启用诊断日志时生成）；其中 kernel_logs 是进程级日志，可能混入其他节点。",
		"- `panic.txt`：仅在程序崩溃时生成",
		"",
		"## 反馈问题时",
		"",
		"日志可能仍含节点、账号及本机路径信息，分享前请逐项检查并手动脱敏。",
	)
	if err := os.WriteFile(filepath.Join(s.runDir, "index.md"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	_ = s.writeIssueTemplate()
	return nil
}

// Summary 运行摘要（用于 index.md）
type Summary struct {
	Total   int
	Alive   int
	Dead    int
	Retried int
	CSVPath string
	// CSVFiles 本次实际写出的每一份 CSV（根日志用它替代「只给一个目录」，
	// 避免 debug 自动打开目录时用户点错文件）。
	CSVFiles []string
}

func (s *Sink) writeIssueTemplate() error {
	path := filepath.Join(s.runDir, "ISSUE_TEMPLATE.md")
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	return os.WriteFile(path, []byte(issueTemplate), 0o600)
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
	clean.Kernel = append([]string(nil), tr.Kernel...)
	if len(clean.Kernel) > s.opts.MaxLogLines {
		clean.Kernel = clean.Kernel[len(clean.Kernel)-s.opts.MaxLogLines:]
	}
	for i := range clean.Kernel {
		clean.Kernel[i] = redact.Text(clean.Kernel[i])
	}
	data, err := json.MarshalIndent(&clean, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), data, 0o600); err != nil {
		return err
	}
	st := s.statsOrNew()
	st.mu.Lock()
	st.written[tr.Index] = struct{}{}
	st.mu.Unlock()
	return nil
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
	defer f.Close()
	_, err = f.WriteString(redact.Text(strings.Join(lines, "\n")) + "\n")
	return err
}

// OpenRunDir 在 Windows 资源管理器中打开日志目录；拆分来源后打开根目录。
func (s *Sink) OpenRunDir() {
	if !s.Enabled() {
		return
	}
	dir := s.runDir
	if len(s.sources) > 0 {
		dir = filepath.Dir(s.runDir)
	}
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("explorer", dir).Start()
	case "darwin":
		_ = exec.Command("open", dir).Start()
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
