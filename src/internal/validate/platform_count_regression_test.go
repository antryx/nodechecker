package validate

import (
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestActivePlatformCountDeduplicatesAliases(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Unlock.Enabled = true
	cfg.Unlock.EnableAllPlatforms = false
	cfg.Unlock.Platforms = []string{"chatgpt", "ChatGPT_web", "netflix", "netflix"}
	if got := activePlatformCount(cfg); got != 2 {
		t.Fatalf("actual distinct detectors = %d, want 2", got)
	}
}
