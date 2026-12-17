package exporter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/antryx/nodechecker/internal/unlock"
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

func TestBatch3PlatformOptionalBlankMetadata(t *testing.T) {
	want := map[string]bool{
		"ip_pure_score": true,
		"ip_scam_score": true,
		"ip_asn":        true,
		"ip_native":     false,
		"netflix":       false,
	}
	found := make(map[string]bool)
	for _, p := range unlock.AllPlatformDefs() {
		if expected, ok := want[p.ID]; ok {
			found[p.ID] = true
			if p.OptionalBlank != expected {
				t.Errorf("platform %q OptionalBlank = %v, want %v", p.ID, p.OptionalBlank, expected)
			}
		}
	}
	for id := range want {
		if !found[id] {
			t.Errorf("platform %q not found in unlock.AllPlatformDefs()", id)
		}
	}
}
