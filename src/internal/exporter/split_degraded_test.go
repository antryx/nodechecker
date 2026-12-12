package exporter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/tester"
)

// TestSplitPartialSourceFailureStillSucceeds 覆盖 B1：
// 多来源里个别机场挂掉是日常事件。只要还有来源成功写盘，就不应把整轮当成失败（退出码 1），
// 否则一份失败会连带 9 份正常 CSV 被标成「检测失败」。
func TestSplitPartialSourceFailureStillSucceeds(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "r.csv")

	groups := []parser.SourceGroup{
		{Kind: "subscription", Source: "https://good.example.com/x", Entries: []parser.NodeEntry{
			{Index: 1, Name: "n1", Type: "ss", Server: "192.0.2.1:8388"},
		}},
		{Kind: "subscription", Source: "https://bad.example.com/y", Err: "HTTP 状态码 403"},
	}
	reports := []tester.NodeReport{{Index: 1, Name: "n1", Type: "ss", Server: "192.0.2.1:8388", Region: "-"}}

	res, err := WriteSplitBySource(cfg, groups, reports)
	if err != nil {
		t.Fatalf("partial source failure must not fail the whole run, got: %v", err)
	}
	if res.TotalFiles != 1 || res.EmptySources != 1 || res.WriteFailures != 0 {
		t.Fatalf("unexpected counters: %+v", res)
	}
}

// TestSplitAllSourcesEmptyStillFails 全部来源都没节点时仍然报错（此时没有任何结果可交付）。
func TestSplitAllSourcesEmptyStillFails(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "r.csv")

	groups := []parser.SourceGroup{
		{Kind: "subscription", Source: "https://bad1.example.com/x", Err: "HTTP 状态码 403"},
		{Kind: "subscription", Source: "https://bad2.example.com/y", Err: "timeout"},
	}
	res, err := WriteSplitBySource(cfg, groups, nil)
	if err == nil {
		t.Fatal("all-empty sources must return an error")
	}
	if !strings.Contains(err.Error(), "均未解析到节点") {
		t.Errorf("error should explain nothing parsed, got %q", err.Error())
	}
	if res.EmptySources != 2 || res.TotalFiles != 0 {
		t.Fatalf("unexpected counters: %+v", res)
	}
}

// TestSplitWriteFailureIsFatal 真写盘失败（路径不可写）必须仍是错误，不能被降级吞掉。
func TestSplitWriteFailureIsFatal(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	// 用一个「父路径是普通文件」的目录制造写盘失败
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Output.CSVFile = filepath.Join(blocker, "sub", "r.csv")

	groups := []parser.SourceGroup{
		{Kind: "subscription", Source: "https://good.example.com/x", Entries: []parser.NodeEntry{
			{Index: 1, Name: "n1", Type: "ss", Server: "192.0.2.1:8388"},
		}},
	}
	res, err := WriteSplitBySource(cfg, groups, []tester.NodeReport{{Index: 1, Name: "n1", Region: "-"}})
	if err == nil {
		t.Fatal("write failure must be fatal")
	}
	if res.WriteFailures != 1 {
		t.Fatalf("expected 1 write failure, got %+v", res)
	}
}
