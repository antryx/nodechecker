// Package progressbar 提供 Windows / Linux / macOS 通用的单行实时进度条。
//
// 特点：
//   - 只占用一行（回车覆盖），不会把滚动日志刷满屏幕；
//   - 进度行与逐节点日志共用同一把锁，日志打印前会自动清掉进度行，避免出现半行乱码；
//   - 输出被重定向到文件 / 非交互终端时自动降级为纯文本，不输出控制字符；
//   - Windows 10 及以上自动开启 ANSI 虚拟终端，从而支持彩色进度条。
package progressbar

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/term"
)

const (
	reset   = "\x1b[0m"
	dim     = "\x1b[2m"
	green   = "\x1b[32m"
	yellow  = "\x1b[33m"
	red     = "\x1b[31m"
	cyan    = "\x1b[36m"
	bold    = "\x1b[1m"
	clearLn = "\r\x1b[2K"
)

// Bar 单行实时进度条
type Bar struct {
	w     io.Writer
	total int

	mu      sync.Mutex
	done    int
	ok      int
	fail    int
	retried int
	current string
	width   int // 上一次渲染的可见宽度（用于擦除残留字符）

	start    time.Time
	enabled  bool
	color    bool
	finished bool
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// New 创建进度条；enabled 为 false 或输出非交互终端时自动降级
func New(w io.Writer, total int, enabled, color bool) *Bar {
	isTTY := isTerminal(w)
	if isTTY {
		// Windows 交互控制台即使禁用彩色也要先切到 UTF-8 代码页，避免中文纯文本乱码
		initConsoleOutput()
	}
	b := &Bar{
		w:       w,
		total:   total,
		enabled: enabled && total > 0 && isTTY,
		start:   time.Now(),
		stopCh:  make(chan struct{}),
	}
	if b.enabled && color {
		b.color = enableVirtualTerminal()
	}
	return b
}

// Start 启动后台刷新协程（每 200ms 刷新一次，避免高频写入拖慢 Windows 控制台）
func (b *Bar) Start() {
	if !b.enabled {
		return
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				b.render()
			case <-b.stopCh:
				return
			}
		}
	}()
}

// Update 记录一个节点完成
func (b *Bar) Update(alive bool, retried bool, current string) {
	if !b.enabled {
		return
	}
	b.mu.Lock()
	b.done++
	if alive {
		b.ok++
	} else {
		b.fail++
	}
	if retried {
		b.retried++
	}
	b.current = SanitizeLine(current)
	b.mu.Unlock()
}

// Logf 打印一行普通日志（会自动擦除进度行，打印后立即恢复进度行）
func (b *Bar) Logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	if !b.enabled {
		fmt.Fprint(b.w, line)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.finished {
		// 进度条已结束后不再重画尾行，避免留下无换行残行
		fmt.Fprint(b.w, line)
		return
	}
	b.clearLineLocked()
	fmt.Fprint(b.w, line)
	b.width = 0
	b.renderLocked(true)
}

// Println 打印一行普通日志
func (b *Bar) Println(args ...any) {
	b.Logf("%s\n", fmt.Sprint(args...))
}

// Finish 结束进度条（打印最终一行并换行）
func (b *Bar) Finish() {
	if !b.enabled {
		return
	}
	b.mu.Lock()
	finished := b.finished
	b.finished = true
	b.mu.Unlock()
	if finished {
		return
	}
	close(b.stopCh)
	b.wg.Wait()

	b.mu.Lock()
	defer b.mu.Unlock()
	b.clearLineLocked()
	b.renderLocked(true)
	fmt.Fprint(b.w, "\n")
}

// Abort 中断进度条（例如收到 Ctrl+C），仅擦除进度行
func (b *Bar) Abort() {
	if !b.enabled {
		return
	}
	b.mu.Lock()
	if b.finished {
		b.mu.Unlock()
		return
	}
	b.finished = true
	select {
	case <-b.stopCh:
	default:
		close(b.stopCh)
	}
	b.mu.Unlock()
	b.wg.Wait()

	b.mu.Lock()
	defer b.mu.Unlock()
	b.clearLineLocked()
}

func (b *Bar) clearLineLocked() {
	if b.color {
		fmt.Fprint(b.w, clearLn)
		return
	}
	if b.width > 0 {
		fmt.Fprint(b.w, "\r", strings.Repeat(" ", b.width), "\r")
	} else {
		fmt.Fprint(b.w, "\r")
	}
}

// render 定时刷新
func (b *Bar) render() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.finished {
		return
	}
	b.renderLocked(false)
}

func (b *Bar) renderLocked(final bool) {
	line := b.compose(final)
	pad := ""
	visWidth := displayWidth(stripANSI(line))
	if b.width > visWidth {
		pad = strings.Repeat(" ", b.width-visWidth)
	}
	if b.color {
		fmt.Fprint(b.w, clearLn, line, pad)
	} else {
		fmt.Fprint(b.w, "\r", line, pad)
	}
	b.width = visWidth
}

func (b *Bar) compose(final bool) string {
	done := b.done
	if done > b.total {
		done = b.total
	}
	pct := 0
	if b.total > 0 {
		pct = done * 100 / b.total
	}

	const barCells = 24
	filled := pct * barCells / 100

	elapsed := time.Since(b.start)
	elapsedStr := shortDur(elapsed)
	tail := ""
	if !final && done > 0 {
		avg := elapsed / time.Duration(done)
		remain := avg * time.Duration(b.total-done)
		tail = fmt.Sprintf("  剩余 %s", shortDur(remain))
	}

	var sb strings.Builder
	if b.color {
		barColor := green
		if pct < 100 {
			barColor = cyan
		}
		sb.WriteString(bold + "[" + reset + barColor + strings.Repeat("█", filled) + dim + strings.Repeat("░", barCells-filled) + reset + bold + "]" + reset)
		sb.WriteString(fmt.Sprintf(" %3d/%d %3d%%", done, b.total, pct))
		sb.WriteString("  " + dim + "|" + reset)
		sb.WriteString(" " + green + "√" + reset + fmt.Sprintf(" %d", b.ok))
		sb.WriteString(" " + red + "×" + reset + fmt.Sprintf(" %d", b.fail))
		if b.retried > 0 {
			sb.WriteString(" " + yellow + "↻" + reset + fmt.Sprintf(" %d", b.retried))
		}
		sb.WriteString("  " + dim + "|" + reset + " " + elapsedStr + tail)
		if b.current != "" && !final {
			sb.WriteString(" " + dim + "|" + reset + " " + truncateDisplay(b.current, 34))
		}
	} else {
		barText := strings.Repeat("█", filled) + strings.Repeat("░", barCells-filled)
		sb.WriteString("[" + barText + "]")
		sb.WriteString(fmt.Sprintf(" %3d/%d %3d%%", done, b.total, pct))
		sb.WriteString(fmt.Sprintf(" | √ %d × %d", b.ok, b.fail))
		if b.retried > 0 {
			sb.WriteString(fmt.Sprintf(" ↻ %d", b.retried))
		}
		sb.WriteString(" | " + elapsedStr + tail)
		if b.current != "" && !final {
			sb.WriteString(" | " + truncateDisplay(b.current, 34))
		}
	}
	return sb.String()
}

func shortDur(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	switch {
	case h > 0:
		return fmt.Sprintf("%dh%02dm%02ds", h, m, s)
	case m > 0:
		return fmt.Sprintf("%dm%02ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

// SanitizeLine 把换行、回车、制表符及其他控制字符转为可见安全文本，
// 防止外部节点名或错误文本拆断单行进度条或逐行日志文件（不影响 CSV/JSON 原字段）。
func SanitizeLine(s string) string {
	var needs bool
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\r':
			sb.WriteString(`\r`)
		case r == '\t':
			sb.WriteString(`\t`)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			sb.WriteByte('?')
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// runeDisplayWidth 返回单个 rune 在等宽终端里的近似列宽：
// 进度条自身符号（█/░/√/×/↻/…）按 1 列计，中日韩全角与常见表情按 2 列计，组合附加符按 0 列计。
func runeDisplayWidth(r rune) int {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return 0
	}
	if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) {
		return 0
	}
	if r < 0x80 {
		return 1
	}
	switch {
	case unicode.In(r, unicode.Han, unicode.Hangul, unicode.Hiragana, unicode.Katakana, unicode.Bopomofo, unicode.Yi):
		return 2
	case (r >= 0x1100 && r <= 0x115f) ||
		(r >= 0x2e80 && r <= 0x303e) ||
		(r >= 0x3040 && r <= 0xa4cf) ||
		(r >= 0xac00 && r <= 0xd7a3) ||
		(r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0xfe10 && r <= 0xfe19) ||
		(r >= 0xfe30 && r <= 0xfe6f) ||
		(r >= 0xff00 && r <= 0xff60) ||
		(r >= 0xffe0 && r <= 0xffe6) ||
		(r >= 0x1f1e6 && r <= 0x1f1ff) ||
		(r >= 0x1f300 && r <= 0x1faff) ||
		(r >= 0x20000 && r <= 0x3fffd):
		return 2
	default:
		return 1
	}
}

func displayWidth(s string) int {
	cols := 0
	for _, r := range s {
		cols += runeDisplayWidth(r)
	}
	return cols
}

// truncateDisplay 按终端显示宽度截断（先将控制字符/换行转为可见文本），超出时以「..」结尾，
// 保证进度条在等宽字体下不会因中日韩字符或换行而错位。
func truncateDisplay(s string, maxCols int) string {
	s = SanitizeLine(s)
	runes := []rune(s)
	cols := 0
	var out []rune
	for _, r := range runes {
		w := runeDisplayWidth(r)
		if cols+w > maxCols-2 && len(runes) > len(out)+1 {
			out = append(out, '.', '.')
			break
		}
		out = append(out, r)
		cols += w
	}
	return string(out)
}

// stripANSI 去掉 ANSI 转义序列后计算真实可见宽度
func stripANSI(s string) string {
	var sb strings.Builder
	inEsc := false
	for _, r := range s {
		if inEsc {
			if r == 'm' || r == 'K' {
				inEsc = false
			}
			continue
		}
		if r == '\x1b' {
			inEsc = true
			continue
		}
		if r == '\r' {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}
