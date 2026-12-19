package parser

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestParseSourcesAssignsContinuousIndicesAcrossGroups(t *testing.T) {
	link := func(host, name string) string {
		return "ss://YWVzLTI1Ni1nY206cHc@" + host + ":8388#" + name
	}
	dir := t.TempDir()
	first := filepath.Join(dir, "first.txt")
	second := filepath.Join(dir, "second.txt")
	if err := os.WriteFile(first, []byte(link("192.0.2.1", "one")+"\n"+link("192.0.2.2", "two")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte(link("192.0.2.3", "three")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	groups, warnings := ParseSources(config.InputsConfig{
		LocalFiles:  []string{first, second},
		ManualNodes: []string{link("192.0.2.4", "four"), link("192.0.2.5", "five")},
	})
	if len(warnings) != 0 || len(groups) != 3 {
		t.Fatalf("groups/warnings = %+v / %v", groups, warnings)
	}
	wantNames := [][]string{{"one", "two"}, {"three"}, {"four", "five"}}
	wantSources := []string{first, second, "manual_nodes"}
	next := 1
	for gi, group := range groups {
		if group.Source != wantSources[gi] || len(group.Entries) != len(wantNames[gi]) {
			t.Fatalf("group %d = %+v", gi, group)
		}
		for i, entry := range group.Entries {
			if entry.Index != next || entry.Name != wantNames[gi][i] || entry.Source != wantSources[gi] {
				t.Errorf("entry %d = %+v, want index %d/name %q/source %q", gi, entry, next, wantNames[gi][i], wantSources[gi])
			}
			next++
		}
	}
	if next != 6 {
		t.Fatalf("assigned %d entries, want 5", next-1)
	}
}
