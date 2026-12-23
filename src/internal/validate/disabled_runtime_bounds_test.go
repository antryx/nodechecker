package validate

import (
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

// 运行时对 latency.ping_count、unlock.timeout_sec / unlock.retries 的安全上限
// 是无条件硬报错（见 main.go），validate 必须同样无条件报 LevelError：
// 否则「关闭该功能 + 超限值」在 -validate 放行、正式运行时直接退出。
// 调优警告（偏少/过多、超时过长、重试过多）仍须随 Enabled 门控（见 CON16），
// 本测试同时锁住两级语义：禁用时上限仍是 Error、警告仍被抑制。
func TestDisabledSectionsStillRejectUnsafeRuntimeBounds(t *testing.T) {
	t.Run("latency_ping_count_over_max_when_disabled", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Latency.Enabled = false
		cfg.Latency.PingCount = config.MaxLatencyPingCount + 1
		res := &Result{}
		checkLatency(res, cfg)
		is := findIssue(res.Issues, "latency.ping_count")
		if is == nil || is.Level != LevelError {
			t.Fatalf("disabled latency with over-max ping_count must be LevelError, got %+v", is)
		}
	})

	t.Run("unlock_timeout_over_max_when_disabled", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Unlock.Enabled = false
		cfg.Unlock.TimeoutSec = config.MaxNodeTimeoutSec + 1
		res := &Result{}
		checkUnlock(res, cfg)
		is := findIssue(res.Issues, "unlock.timeout_sec")
		if is == nil || is.Level != LevelError {
			t.Fatalf("disabled unlock with over-max timeout_sec must be LevelError, got %+v", is)
		}
	})

	t.Run("unlock_retries_over_max_when_disabled", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Unlock.Enabled = false
		cfg.Unlock.Retries = int(config.MaxUnlockRetries) + 1
		res := &Result{}
		checkUnlock(res, cfg)
		is := findIssue(res.Issues, "unlock.retries")
		if is == nil || is.Level != LevelError {
			t.Fatalf("disabled unlock with over-max retries must be LevelError, got %+v", is)
		}
	})

	t.Run("disabled_within_bounds_suppresses_tuning_warns", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Latency.Enabled = false
		cfg.Latency.PingCount = 2 // 启用时会报「偏少」警告，禁用时须抑制（CON16）
		cfg.Unlock.Enabled = false
		cfg.Unlock.TimeoutSec = 30 // 大于 25 时启用会警告，禁用时须抑制
		cfg.Unlock.Retries = 5     // 大于 3 时启用会警告，禁用时须抑制
		res := &Result{}
		checkLatency(res, cfg)
		checkUnlock(res, cfg)
		for _, field := range []string{"latency.ping_count", "unlock.timeout_sec", "unlock.retries"} {
			if is := findIssue(res.Issues, field); is != nil {
				t.Fatalf("disabled section must not report %s within bounds, got %+v", field, is)
			}
		}
	})
}
