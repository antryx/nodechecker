package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunBatMissingInputFailsAndConfigRequiresRootKey(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "run.bat"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	start := strings.Index(text, ":missing_input")
	end := strings.Index(text, ":check_cfg")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("run.bat missing-input/check_cfg labels not found")
	}
	missing := text[start:end]
	if !strings.Contains(missing, "goto fail") || strings.Contains(missing, "goto collect_args") {
		t.Fatalf("missing input must fail instead of skipping to a successful run:\n%s", missing)
	}
	if !strings.Contains(text, ":maybe_config") || !strings.Contains(text, `findstr /i /c:"inputs:"`) {
		t.Fatal("config.yaml basename alone must not select the config path")
	}
}
