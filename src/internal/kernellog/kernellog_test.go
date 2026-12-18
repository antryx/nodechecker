package kernellog

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/redact"
	"github.com/metacubex/mihomo/log"
)

func TestCaptureStopIsFastIdempotentAndNilSafe(t *testing.T) {
	stop := Capture(nil, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for i := 0; i < 5; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); stop() }()
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("capture stop blocked")
	}
}

func TestHeadTailBufferNoTruncation(t *testing.T) {
	buf := newHeadTailBuffer(5)
	for i := 1; i <= 5; i++ {
		buf.add(fmt.Sprintf("L%d", i))
	}
	got, dropped := buf.snapshot()
	want := []string{"L1", "L2", "L3", "L4", "L5"}
	if dropped != 0 || !reflect.DeepEqual(got, want) {
		t.Fatalf("got=%v dropped=%d, want=%v dropped=0", got, dropped, want)
	}
}

func TestHeadTailBufferPreservesHeadAndTailWithinMax(t *testing.T) {
	buf := newHeadTailBuffer(10) // headCap=2, tailCap=8 -> marker takes 1 slot, keep 7 tail
	for i := 1; i <= 20; i++ {
		buf.add(fmt.Sprintf("L%d", i))
	}
	got, dropped := buf.snapshot()
	if len(got) != 10 {
		t.Fatalf("len=%d, want 10: %v", len(got), got)
	}
	if dropped != 11 {
		t.Fatalf("dropped=%d, want 11: %v", dropped, got)
	}
	if got[0] != "L1" || got[1] != "L2" {
		t.Fatalf("head not preserved: %v", got[:3])
	}
	if !strings.Contains(got[2], "已省略中间 11 行") {
		t.Fatalf("missing omission marker: %q", got[2])
	}
	if got[3] != "L14" || got[9] != "L20" {
		t.Fatalf("tail not preserved: %v", got[3:])
	}

	// Tiny maxLines boundaries
	b1 := newHeadTailBuffer(1)
	b1.add("A")
	b1.add("B")
	if g, d := b1.snapshot(); d != 1 || !reflect.DeepEqual(g, []string{"B"}) {
		t.Fatalf("maxLines=1: got=%v dropped=%d", g, d)
	}
	b2 := newHeadTailBuffer(2)
	b2.add("A")
	b2.add("B")
	b2.add("C")
	if g, d := b2.snapshot(); d != 1 || !reflect.DeepEqual(g, []string{"A", "C"}) {
		t.Fatalf("maxLines=2: got=%v dropped=%d", g, d)
	}
	b3 := newHeadTailBuffer(3)
	b3.add("A")
	b3.add("B")
	b3.add("C")
	b3.add("D")
	if g, d := b3.snapshot(); len(g) != 3 || d != 2 || g[0] != "A" || g[2] != "D" || !strings.Contains(g[1], "2 行") {
		t.Fatalf("maxLines=3: got=%v dropped=%d", g, d)
	}
}

func TestCaptureReceivesEventsWhenLevelSilent(t *testing.T) {
	prev := log.Level()
	log.SetLevel(log.SILENT)
	t.Cleanup(func() { log.SetLevel(prev) })

	var out []string
	var stats CaptureStats
	stop := CaptureFiltered(&out, 10, nil, &stats)
	marker := "kernellog-silent-check-marker"
	log.Warnln("%s", marker)
	time.Sleep(20 * time.Millisecond)
	stop()

	if stats.Total == 0 {
		t.Fatalf("expected CaptureFiltered to receive log events even under log.SILENT")
	}
	found := false
	for _, line := range out {
		if strings.Contains(line, marker) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected marker %q in captured lines %v", marker, out)
	}
}

func TestCapturePrefixesLevelAndFiltersRoutineDebugNoise(t *testing.T) {
	prev := log.Level()
	log.SetLevel(log.SILENT)
	t.Cleanup(func() { log.SetLevel(prev) })

	var sawBareDNS bool
	var out []string
	var stats CaptureStats
	stop := CaptureFiltered(&out, 20, func(line string) bool {
		if strings.HasPrefix(line, "[DNS] ") {
			sawBareDNS = true
		}
		return true
	}, &stats)

	log.Debugln("REALITY localAddr: 1.2.3.4:5555 is using X25519MLKEM768")
	log.Debugln("uTLS handshake client hello sent")
	log.Debugln("REALITY handshake failed: timeout")
	log.Infoln("[DNS] cache hit example.com --> [1.2.3.4] A")
	log.Warnln("proxy warning sample")
	log.Errorln("proxy error sample")
	time.Sleep(30 * time.Millisecond)
	stop()

	if !sawBareDNS {
		t.Fatalf("expected keep callback to receive bare payload starting with [DNS] ")
	}
	if stats.Filtered < 2 {
		t.Fatalf("expected routine DEBUG handshake chatter to be filtered, stats=%+v out=%v", stats, out)
	}
	joined := strings.Join(out, "\n")
	for _, want := range []string{
		"[DEBUG] REALITY handshake failed: timeout",
		"[INFO] [DNS] cache hit example.com",
		"[WARN] proxy warning sample",
		"[ERROR] proxy error sample",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing expected prefixed line %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "X25519MLKEM768") || strings.Contains(joined, "uTLS handshake client hello") {
		t.Errorf("expected noisy DEBUG lines to be dropped, got:\n%s", joined)
	}
}

func TestCaptureFiltersAndRedactsBeforeTruncating(t *testing.T) {
	prev := log.Level()
	log.SetLevel(log.SILENT)
	t.Cleanup(func() { log.SetLevel(prev) })

	secret := "FAKEkernelSecret600"
	redact.SetSubscriptionSecrets([]string{"https://example.com/sub?token=" + secret})
	defer redact.SetSubscriptionSecrets(nil)

	var sawAfter600 bool
	var out []string
	var stats CaptureStats
	stop := CaptureFiltered(&out, 10, func(line string) bool {
		if strings.Contains(line, "marker-after-600") {
			sawAfter600 = true
		}
		return true
	}, &stats)

	// 令敏感值横跨 600 rune 边界，且筛选关键词位于 600 rune 之后
	log.Debugln("%s%s marker-after-600", strings.Repeat("a", 594), secret)
	time.Sleep(30 * time.Millisecond)
	stop()

	if !sawAfter600 {
		t.Fatal("keep callback did not receive content past 600 runes")
	}
	if len(out) != 1 {
		t.Fatalf("expected 1 line, got %v", out)
	}
	if strings.Contains(out[0], "FAKEkernel") || !strings.Contains(out[0], "[已隐藏]") {
		t.Fatalf("secret fragment leaked across truncation boundary: %q", out[0])
	}
}

func TestHeadTailBufferLazyAllocation(t *testing.T) {
	buf := newHeadTailBuffer(1000)
	buf.add("only-one")
	buf.add("two")
	got, dropped := buf.snapshot()
	if dropped != 0 || !reflect.DeepEqual(got, []string{"only-one", "two"}) {
		t.Fatalf("got=%v dropped=%d", got, dropped)
	}
	if cap(buf.tail) >= 1000 || cap(got) >= 1000 {
		t.Fatalf("expected lazy allocation far below maxLines, tailCap=%d outCap=%d", cap(buf.tail), cap(got))
	}
}
