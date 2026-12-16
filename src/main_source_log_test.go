package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/parser"
)

func TestSourceLogName(t *testing.T) {
	for _, tc := range []struct {
		group parser.SourceGroup
		want  string
	}{
		{parser.SourceGroup{Kind: "subscription", Source: "https://user:pass@example.com/private?token=secret"}, "example.com"},
		{parser.SourceGroup{Kind: "subscription", Source: "https://user:pass@example.com/private?token=secret", Alias: "我的机场"}, "我的机场"},
		{parser.SourceGroup{Kind: "subscription", Source: "https://user:pass@example.com/private?token=secret", Alias: "https://a.example/sub?token=secret"}, "https___a.example_[已隐藏]"},
		{parser.SourceGroup{Kind: "subscription", Source: "not-a-valid-url"}, "订阅"},
		{parser.SourceGroup{Kind: "file", Source: "/path/to/nodes.txt"}, "nodes.txt"},
		{parser.SourceGroup{Kind: "manual", Source: "secret"}, "手动节点"},
	} {
		got := sourceLogName(tc.group)
		if got != tc.want || strings.Contains(got, "secret") {
			t.Errorf("got %q want %q", got, tc.want)
		}
	}
}

func TestCloseDebugLogsWritesIndexWithoutSplitResult(t *testing.T) {
	dir := t.TempDir()
	sink, err := debuglog.Init(debuglog.Options{
		Enabled: true,
		Dir:     dir,
		Prefix:  "运行",
	})
	if err != nil {
		t.Fatal(err)
	}
	groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://example.com/sub"}}
	child, err := sink.AddSource(sourceLogName(groups[0]), nil)
	if err != nil {
		t.Fatal(err)
	}

	closeDebugLogs(sink, []*debuglog.Sink{child}, groups, nil, nil, false)

	for _, runDir := range []string{sink.RunDir(), child.RunDir()} {
		if _, err := os.Stat(filepath.Join(runDir, "index.md")); err != nil {
			t.Errorf("expected index.md in %s: %v", runDir, err)
		}
	}
}
