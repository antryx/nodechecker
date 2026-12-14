package exporter

import (
	"strings"
	"testing"
)

func TestBatch9SourceControlCharacters(t *testing.T) {
	got := SanitizeSourceName("source\x00\x01\x7fname")
	if strings.ContainsAny(got, "\x00\x01\x7f") {
		t.Fatalf("control characters remain in filename: %q", got)
	}
}
