package parser

import (
	"reflect"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestMixedCommentDoesNotDropInvalidLine(t *testing.T) {
	input := "# documentation mentions proxies: here\nexample.com:443\n" + stickyLinks
	entries, err := ParseContentOrderPreserving([]byte(input), "test", false, nil)
	if err != nil || len(entries) != 4 || entries[0].ParseError == "" {
		t.Fatalf("invalid line was lost: %+v, %v", entries, err)
	}
}

func TestRewriteURLIsNotNode(t *testing.T) {
	input := "[URL Rewrite]\nhttps://ads.example.com/ad.js - reject\nhttps://other.example/ - reject\n" + stickyLinks
	entries, err := ParseContentOrderPreserving([]byte(input), "test", false, nil)
	if err != nil || len(entries) != 3 {
		t.Fatalf("rewrite treated as node: %+v, %v", entries, err)
	}
}

func TestBlankManualNodesSkipped(t *testing.T) {
	groups, warnings := ParseSources(config.InputsConfig{ManualNodes: []string{"", "  "}})
	if len(groups) != 0 || len(warnings) != 0 {
		t.Fatalf("blank group: %+v / %+v", groups, warnings)
	}
}

func TestWireGuardBase64AndPeerEndpoint(t *testing.T) {
	n := ParseWireGuardURI("wg://example.com:51820?privatekey=abc+def&publickey=ghi+jkl&reserved=+v8B")
	if n == nil || n["private-key"] != "abc+def" || n["public-key"] != "ghi+jkl" || !reflect.DeepEqual(n["reserved"], []int{250, 255, 1}) {
		t.Fatalf("unexpected wireguard data: %#v", n)
	}
	entry := mapToEntry(map[string]any{"type": "wireguard", "peers": []any{map[string]any{"server": "peer.example", "port": 51820}}}, "wg", "test")
	if entry.Server != "peer.example:51820" {
		t.Fatalf("peer endpoint missing: %+v", entry)
	}
}
