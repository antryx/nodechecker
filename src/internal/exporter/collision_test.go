package exporter

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/tester"
)

func TestSplitConcurrentSameTimestampNoClobber(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "custom.csv")
	fixed := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	original := filepath.Join(dir, "custom_20261214_120000.csv")
	if err := os.WriteFile(original, []byte("historic"), 0o600); err != nil {
		t.Fatal(err)
	}
	const total = 16
	var wg sync.WaitGroup
	paths := make([]string, total)
	errs := make([]error, total)
	for i := range paths {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("node-%02d", i)
			groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://example.test", Alias: "source", Entries: []parser.NodeEntry{{Index: 1}}}}
			result, err := writeSplitBySourceAt(cfg, groups, []tester.NodeReport{{Index: 1, Name: name}}, fixed)
			if err == nil {
				paths[i] = result.Files[0].Path
			}
			errs[i] = err
		}(i)
	}
	wg.Wait()
	seen := map[string]bool{original: true}
	for i, path := range paths {
		if errs[i] != nil {
			t.Fatalf("export %d: %v", i, errs[i])
		}
		if seen[path] {
			t.Fatalf("duplicate or overwritten path %q", path)
		}
		seen[path] = true
		rows := readCSV(t, path)
		if len(rows) != 2 || rows[1][0] != fmt.Sprintf("node-%02d", i) {
			t.Fatalf("unexpected rows %d: %v", i, rows)
		}
		if !strings.Contains(filepath.Base(path), "custom") {
			t.Fatalf("changed -o filename compatibility: %s", path)
		}
	}
	if data, err := os.ReadFile(original); err != nil || string(data) != "historic" {
		t.Fatalf("original changed: %q %v", data, err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".node-checker-*.tmp"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("temporary files: %v, %v", matches, err)
	}
}
