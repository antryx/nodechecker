package unlock

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestExitCooldownNormalizesIPRepresentations(t *testing.T) {
	var cooldowns sync.Map
	var count atomic.Int64

	noteExitCooldown(&cooldowns, &count, "::ffff:192.0.2.55", 30, 60)
	if !exitCooldownActive(&cooldowns, &count, "192.0.2.55") {
		t.Fatal("IPv4-mapped and plain IPv4 spellings did not share a cooldown")
	}
	noteExitCooldown(&cooldowns, &count, "192.0.2.55", 30, 60)
	if got := count.Load(); got != 1 {
		t.Fatalf("same address created duplicate cooldown entries: count=%d", got)
	}

	noteExitCooldown(&cooldowns, &count, "not an IP", 30, 60)
	if exitCooldownActive(&cooldowns, &count, "not an IP") || count.Load() != 1 {
		t.Fatalf("invalid address became a cooldown key: count=%d", count.Load())
	}
	keys := 0
	cooldowns.Range(func(_, _ any) bool {
		keys++
		return true
	})
	if keys != 1 {
		t.Fatalf("cooldown key count=%d, want 1", keys)
	}
}
