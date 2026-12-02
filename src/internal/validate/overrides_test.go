package validate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestConfigWithAppliesOverridesBeforeSemanticChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("network:\n  concurrent: 8\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	called := false
	res := ConfigWith(path, func(cfg *config.Config) {
		called = true
		cfg.Network.Concurrent = 80
		cfg.SpeedTest.Enabled = false
	})
	if !called {
		t.Fatal("override callback was not called")
	}

	found := false
	for _, issue := range res.Issues {
		if issue.Field == "network.concurrent" && strings.Contains(issue.Problem, "80") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("semantic validation did not use overridden config: %+v", res.Issues)
	}

	found = false
	for _, issue := range res.Issues {
		if issue.Field == "speedtest.enabled" && strings.Contains(issue.Problem, "已关闭") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("speed-test override was not reflected in validation: %+v", res.Issues)
	}
}

func TestConfigWithDoesNotApplyOverridesWhenConfigCannotLoad(t *testing.T) {
	called := false
	res := ConfigWith(filepath.Join(t.TempDir(), "missing.yaml"), func(*config.Config) {
		called = true
	})
	if called {
		t.Fatal("override callback must not run when config cannot be loaded")
	}
	if res.OK() {
		t.Fatal("missing config should remain a validation error")
	}
}
