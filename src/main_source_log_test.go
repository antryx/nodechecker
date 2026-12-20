package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/exporter"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/tester"
)

func TestDeriveSourceBucket(t *testing.T) {
	for _, tc := range []struct {
		group parser.SourceGroup
		want  string
	}{
		// 未配别名：域名 + 路径里最能区分来源的一段；路径与查询里的凭据不进目录名。
		{parser.SourceGroup{Kind: "subscription", Source: "https://user:pass@example.com/private?token=secret"}, "example.com_private"},
		{parser.SourceGroup{Kind: "subscription", Source: "https://user:pass@example.com/private?token=secret", Alias: "我的机场"}, "我的机场"},
		{parser.SourceGroup{Kind: "subscription", Source: "https://user:pass@example.com/private?token=secret", Alias: "https://a.example/sub?token=secret"}, "https___a.example_[已隐藏]"},
		// 主机名解析不出来时退化为固定前缀 + URL 短哈希，仍然一条来源一个目录。
		{parser.SourceGroup{Kind: "subscription", Source: "not-a-valid-url"}, "subscription_66df"},
		{parser.SourceGroup{Kind: "file", Source: "/path/to/nodes.txt"}, "nodes.txt"},
		{parser.SourceGroup{Kind: "manual", Source: "secret"}, "手动节点"},
	} {
		got := exporter.DeriveSourceBucket(tc.group)
		if got != tc.want || strings.Contains(got, "secret") {
			t.Errorf("got %q want %q", got, tc.want)
		}
	}
}

func TestCloseDebugLogsSeparatesCancelledFromDead(t *testing.T) {
	dir := t.TempDir()
	sink, err := debuglog.Init(debuglog.Options{Enabled: true, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	groups := []parser.SourceGroup{{
		Kind: "subscription", Source: "https://example.com/sub",
		Entries: []parser.NodeEntry{{Index: 1}, {Index: 2}, {Index: 3}},
	}}
	child, err := sink.AddSource(exporter.DeriveSourceBucket(groups[0]), nil)
	if err != nil {
		t.Fatal(err)
	}
	reports := []tester.NodeReport{
		{Index: 1, Alive: true},
		{Index: 2, FailureKind: "cancelled"},
		{Index: 3, FailureKind: "network", ErrorMsg: "connection refused"},
	}
	closeDebugLogs(sink, []*debuglog.Sink{child}, groups, reports, nil, false)

	for _, runDir := range []string{sink.RunDir(), child.RunDir()} {
		data, err := os.ReadFile(filepath.Join(runDir, "README.md"))
		if err != nil {
			t.Fatal(err)
		}
		index := string(data)
		for _, want := range []string{"输入节点: 3", "可用节点: 1", "失败节点: 1", "已取消节点: 1"} {
			if !strings.Contains(index, want) {
				t.Errorf("%s missing %q:\n%s", runDir, want, index)
			}
		}
	}
}

func TestCloseDebugLogsWritesIndexWithoutSplitResult(t *testing.T) {
	dir := t.TempDir()
	sink, err := debuglog.Init(debuglog.Options{
		Enabled: true,
		Dir:     dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://example.com/sub"}}
	child, err := sink.AddSource(exporter.DeriveSourceBucket(groups[0]), nil)
	if err != nil {
		t.Fatal(err)
	}

	closeDebugLogs(sink, []*debuglog.Sink{child}, groups, nil, nil, false)

	for _, runDir := range []string{sink.RunDir(), child.RunDir()} {
		if _, err := os.Stat(filepath.Join(runDir, "README.md")); err != nil {
			t.Errorf("expected README.md in %s: %v", runDir, err)
		}
	}
}
