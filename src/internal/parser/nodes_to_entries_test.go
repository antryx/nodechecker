package parser

import "testing"

// TestNodesToEntries 锁住三条转换兜底共用的规则：
// http 链接补 tls=false、NormalizeNode 过滤非法节点、单节点时才把显式名字当节点名。
func TestNodesToEntries(t *testing.T) {
	t.Run("多条结果不改名_http补tls", func(t *testing.T) {
		nodes := []map[string]any{
			{"type": "http", "name": "a", "server": "1.1.1.1", "port": 8080},
			{"type": "http", "name": "b", "server": "2.2.2.2", "port": 8080},
		}
		got := nodesToEntries(nodes, "http", "显式名", "src")
		if len(got) != 2 {
			t.Fatalf("len=%d want 2", len(got))
		}
		if got[0].Name != "a" || got[1].Name != "b" {
			t.Fatalf("names=%q,%q want a,b", got[0].Name, got[1].Name)
		}
		for i, n := range nodes {
			if v, ok := n["tls"].(bool); !ok || v {
				t.Fatalf("node[%d] tls=%v want false", i, n["tls"])
			}
		}
	})

	t.Run("单条结果用显式名", func(t *testing.T) {
		nodes := []map[string]any{
			{"type": "ss", "name": "原始名", "server": "3.3.3.3", "port": 443},
		}
		got := nodesToEntries(nodes, "ss", "显式名", "src")
		if len(got) != 1 || got[0].Name != "显式名" {
			t.Fatalf("got=%v want 单条且名字被覆盖", got)
		}
	})

	t.Run("原样保留已有tls值", func(t *testing.T) {
		nodes := []map[string]any{
			{"type": "http", "name": "a", "server": "1.1.1.1", "port": 8080, "tls": true},
			{"type": "http", "name": "b", "server": "2.2.2.2", "port": 8080, "tls": true},
		}
		nodesToEntries(nodes, "http", "", "src")
		if v, _ := nodes[0]["tls"].(bool); !v {
			t.Fatalf("已有 tls=true 被覆盖成 %v", nodes[0]["tls"])
		}
	})

	t.Run("非法节点被过滤", func(t *testing.T) {
		nodes := []map[string]any{
			{"name": "缺协议", "server": "1.1.1.1", "port": 443},
			{"type": "ss", "name": "ok", "server": "2.2.2.2", "port": 443},
		}
		got := nodesToEntries(nodes, "ss", "", "src")
		if len(got) != 1 || got[0].Name != "ok" {
			t.Fatalf("got=%v want 只剩 ok", got)
		}
	})

	t.Run("解析错误节点保留并带原因", func(t *testing.T) {
		// 解析错误节点同样要先过 NormalizeNode（type/server/port 齐全），
		// 只靠 mapToEntry 的 _node_checker_parse_error 分支保留原因。
		nodes := []map[string]any{
			{"type": "vmess", "name": "坏节点", "server": "1.1.1.1", "port": 443, "_node_checker_parse_error": "base64 解码失败"},
			{"type": "ss", "name": "ok", "server": "2.2.2.2", "port": 443},
		}
		got := nodesToEntries(nodes, "vmess", "", "src")
		if len(got) != 2 {
			t.Fatalf("len=%d want 2", len(got))
		}
		if got[0].ParseError != "base64 解码失败" {
			t.Fatalf("ParseError=%q", got[0].ParseError)
		}
	})
}
