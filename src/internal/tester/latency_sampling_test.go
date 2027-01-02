package tester

import (
	"testing"
	"time"
)

// 延迟采样：samples 次冷启动样本取最小值，失败样本只计数、不影响结果。
func TestPickBestColdSampleTakesMinimum(t *testing.T) {
	first := probeOutcome{OK: true, Ms: 900}
	seq := []probeOutcome{{OK: true, Ms: 620}, {OK: true, Ms: 410}, {OK: true, Ms: 1500}}
	i := 0
	best, bestMs, bestIdx, failed := pickBestColdSample(first, first.Ms, 4, time.Second, func(time.Duration) probeOutcome {
		out := seq[i]
		i++
		return out
	})
	if failed != 0 {
		t.Fatalf("没有失败样本，failed 应为 0，实际 %d", failed)
	}
	if i != 3 {
		t.Fatalf("samples=4 应补采 3 次，实际 %d 次", i)
	}
	if bestMs != 410 || bestIdx != 2 || best.Ms != 410 {
		t.Fatalf("应取第 3 次（序号 2）的 410ms，实际 bestMs=%v bestIdx=%d best.Ms=%v", bestMs, bestIdx, best.Ms)
	}
}

func TestPickBestColdSampleKeepsFirstWhenOthersSlower(t *testing.T) {
	first := probeOutcome{OK: true, Ms: 300}
	best, bestMs, bestIdx, failed := pickBestColdSample(first, first.Ms, 2, time.Second, func(time.Duration) probeOutcome {
		return probeOutcome{OK: true, Ms: 800}
	})
	if failed != 0 || bestIdx != 0 || bestMs != 300 || best.Ms != 300 {
		t.Fatalf("补充样本更慢时应保留首次采样：bestMs=%v bestIdx=%d failed=%d", bestMs, bestIdx, failed)
	}
}

// 补充样本失败（超时 / 被探测地址限流）不能覆盖已成功的读数，也不能把节点判死。
func TestPickBestColdSampleIgnoresFailures(t *testing.T) {
	first := probeOutcome{OK: true, Ms: 700}
	seq := []probeOutcome{{OK: false, Ms: 0, Err: "探测地址返回 HTTP 429"}, {OK: true, Ms: 500}}
	i := 0
	best, bestMs, bestIdx, failed := pickBestColdSample(first, first.Ms, 4, time.Second, func(time.Duration) probeOutcome {
		if i >= len(seq) {
			i++
			return probeOutcome{OK: false, Err: "连接超时"}
		}
		out := seq[i]
		i++
		return out
	})
	if failed != 2 {
		t.Fatalf("应统计 2 次失败样本，实际 %d", failed)
	}
	if bestMs != 500 || bestIdx != 2 || !best.OK {
		t.Fatalf("应在成功样本里取最小 500ms（序号 2），实际 bestMs=%v bestIdx=%d ok=%v", bestMs, bestIdx, best.OK)
	}
}

// samples<=1 时完全沿用首次采样，不再发起任何请求（旧行为可回退）。
func TestPickBestColdSampleSingleSampleProbesNothing(t *testing.T) {
	first := probeOutcome{OK: true, Ms: 456}
	calls := 0
	best, bestMs, bestIdx, failed := pickBestColdSample(first, first.Ms, 1, time.Second, func(time.Duration) probeOutcome {
		calls++
		return probeOutcome{OK: true, Ms: 1}
	})
	if calls != 0 || bestMs != 456 || bestIdx != 0 || failed != 0 || best.Ms != 456 {
		t.Fatalf("samples=1 不应补采：calls=%d bestMs=%v bestIdx=%d", calls, bestMs, bestIdx)
	}
}

// 补充采样的超时以首样本为基准放宽 3 倍，下限 1s、上限 latency.timeout_ms。
func TestLatencySampleTimeoutBounds(t *testing.T) {
	cases := []struct {
		firstMs  float64
		ping     time.Duration
		want     time.Duration
		why      string
	}{
		{200, 5 * time.Second, time.Second, "3 倍后仍低于 1s，取下限"},
		{400, 5 * time.Second, 1200 * time.Millisecond, "3 倍=1.2s"},
		{2500, 5 * time.Second, 5 * time.Second, "3 倍超过 pingTimeout，取上限"},
		{900, 1500 * time.Millisecond, 1500 * time.Millisecond, "3 倍超过 pingTimeout，取上限"},
		{0, 3 * time.Second, 3 * time.Second, "首样本无耗时（异常路径）直接用 pingTimeout"},
	}
	for _, c := range cases {
		if got := latencySampleTimeout(c.firstMs, c.ping); got != c.want {
			t.Fatalf("latencySampleTimeout(%v, %v) = %v，期望 %v（%s）", c.firstMs, c.ping, got, c.want, c.why)
		}
	}
}

func TestAppendNote(t *testing.T) {
	if got := appendNote("", ""); got != "" {
		t.Fatalf("空+空应为空，实际 %q", got)
	}
	if got := appendNote("", "b"); got != "b" {
		t.Fatalf("空+b 应为 b，实际 %q", got)
	}
	if got := appendNote("a", ""); got != "a" {
		t.Fatalf("a+空应为 a，实际 %q", got)
	}
	if got := appendNote("a", "b"); got != "a｜b" {
		t.Fatalf("a+b 应用｜连接，实际 %q", got)
	}
}
