package progressbar

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestBarDisabledStillPrintsLogs(t *testing.T) {
	// 关闭进度条后，普通日志仍需正常输出，且不得包含任何清行 / ANSI 控制字符
	var buf bytes.Buffer
	b := New(&buf, 10, false, false)
	b.Start()
	b.Update(true, false, "HK-01")
	b.Logf("hello\n")
	b.Finish()
	if got := buf.String(); got != "hello\n" {
		t.Fatalf("disabled bar should print only the log line, got %q", got)
	}
}

func TestBarNonTerminalDegrades(t *testing.T) {
	// 输出到 bytes.Buffer（非终端）时应自动降级：不输出 ANSI 控制字符
	var buf bytes.Buffer
	b := New(&buf, 10, true, true)
	if b.enabled {
		t.Fatal("non-terminal writer should disable the bar")
	}
	b.Start()
	b.Update(true, false, "x")
	b.Finish()
	if strings.Contains(buf.String(), "\x1b") {
		t.Fatalf("degraded output must not contain ANSI escapes: %q", buf.String())
	}
}

func TestComposeText(t *testing.T) {
	b := &Bar{total: 4, done: 3, ok: 2, fail: 1, retried: 1, start: timeNowForTest(), current: "香港 01"}
	text := b.compose(false)
	for _, want := range []string{"3/4", "75%", "√ 2", "× 1", "↻ 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("compose() = %q, 缺少 %q", text, want)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Errorf("无色模式不应包含 ANSI 转义: %q", text)
	}
}

func TestComposeColor(t *testing.T) {
	b := &Bar{total: 2, done: 2, ok: 2, start: timeNowForTest(), color: true}
	text := b.compose(true)
	if !strings.Contains(text, "\x1b[") {
		t.Errorf("彩色模式应包含 ANSI 转义: %q", text)
	}
	if !strings.Contains(stripANSI(text), "2/2") {
		t.Errorf("stripANSI 后应可见进度数字: %q", text)
	}
}

func TestShortDur(t *testing.T) {
	cases := map[int64]string{5: "5s", 65: "1m05s", 3725: "1h02m05s", -3: "0s"}
	for in, want := range cases {
		if got := shortDur(durSec(in)); got != want {
			t.Errorf("shortDur(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestTruncate(t *testing.T) {
	got := truncateDisplay("香港特别行政区节点01", 8)
	if got != "香港特.." {
		t.Errorf("truncateDisplay(香港特别行政区节点01, 8) = %q, want %q", got, "香港特..")
	}
	if w := displayWidth(got); w > 8 {
		t.Errorf("truncateDisplay 超宽: %q (cols=%d)", got, w)
	}
	if exact := truncateDisplay("香港节点", 8); exact != "香港节点" {
		t.Errorf("truncateDisplay 恰好容纳时不应截断: %q", exact)
	}
	if short := truncateDisplay("short", 20); short != "short" {
		t.Errorf("truncateDisplay 不应截断短串: %q", short)
	}
	if nl := truncateDisplay("first\nsecond\r\t!", 34); strings.ContainsAny(nl, "\r\n\t") || nl != `first\nsecond\r\t!` {
		t.Errorf("truncateDisplay 未转义换行/控制字符: %q", nl)
	}
}

func TestPlainClearWidthMatchesCJKColumns(t *testing.T) {
	var buf bytes.Buffer
	b := &Bar{w: &buf, total: 2, enabled: true, color: false, start: timeNowForTest(), current: "香港特别行政区节点测试甲乙丙丁"}
	b.renderLocked(false)
	written := strings.TrimPrefix(buf.String(), "\r")
	if want := displayWidth(written); b.width != want {
		t.Fatalf("recorded width=%d != displayWidth(%q)=%d", b.width, written, want)
	}
	if barSymW := displayWidth("█░√×↻"); barSymW != 5 {
		t.Fatalf("bar symbols should be 1 col each, got %d", barSymW)
	}
	b.current = "ok"
	buf.Reset()
	b.renderLocked(false)
	if !strings.Contains(buf.String(), "  ") {
		t.Fatalf("expected trailing space padding after wide CJK name, got %q", buf.String())
	}
}

func TestLogfAfterFinishDoesNotRedrawBar(t *testing.T) {
	var buf bytes.Buffer
	b := &Bar{w: &buf, total: 2, enabled: true, finished: true, start: timeNowForTest()}
	b.Logf("late-msg\n")
	if got := buf.String(); got != "late-msg\n" {
		t.Fatalf("Logf after Finish must not redraw bar, got %q", got)
	}
}

func TestStripANSI(t *testing.T) {
	in := "\x1b[1m[\x1b[0m\x1b[36m██\x1b[0m] 1/2"
	if got := stripANSI(in); strings.Contains(got, "\x1b") || got != "[██] 1/2" {
		t.Errorf("stripANSI = %q", got)
	}
}

func timeNowForTest() time.Time { return time.Now().Add(-30 * time.Second) }

func durSec(n int64) time.Duration { return time.Duration(n) * time.Second }
