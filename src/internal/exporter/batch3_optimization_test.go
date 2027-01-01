package exporter

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBatch3CopyExclusivePreservesExistingFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.csv")
	dst := filepath.Join(dir, "dst.csv")
	if err := os.WriteFile(src, []byte("new-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyExclusive(src, dst); err != nil {
		t.Fatalf("copyExclusive failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "new-data" {
		t.Fatalf("dst content = %q, %v", got, err)
	}
	if err := os.WriteFile(src, []byte("overwrite-attempt"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = copyExclusive(src, dst)
	if !os.IsExist(err) {
		t.Fatalf("expected os.IsExist error on existing destination, got %v", err)
	}
	got, err = os.ReadFile(dst)
	if err != nil || string(got) != "new-data" {
		t.Fatalf("existing dst was modified: %q, %v", got, err)
	}
}
