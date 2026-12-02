package main

import (
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/parser"
)

func TestSourceLogName(t *testing.T) {
	for _, tc := range []struct {
		group parser.SourceGroup
		want  string
	}{
		{parser.SourceGroup{Kind: "subscription", Source: "https://user:pass@example.com/private?token=secret"}, "example.com"},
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
