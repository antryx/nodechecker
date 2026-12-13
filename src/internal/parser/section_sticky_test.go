package parser

import (
	"fmt"
	"testing"
)

const (
	stickyLinks = "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ@1.2.3.4:8388#LINK1\n" +
		"ss://YWVzLTEyOC1nY206cGFzc3dvcmQ@1.2.3.5:8388#LINK2\n" +
		"trojan://pw@example.com:443?sni=example.com#LINK3\n"
	stickyFlows = "{name: FLOW1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: p}\n" +
		"{name: FLOW2, type: vless, server: 1.2.3.5, port: 443, uuid: 00000000-0000-0000-0000-000000000000}\n"
	stickyHostPort = "1.2.3.4:8388\n1.2.3.5:8388\n"
	stickyINIHead  = "[General]\nloglevel=notify\n\n[Rule]\nDOMAIN-SUFFIX,example.com,DIRECT\nURL-REGEX,^http://ads\\.example\\.com/,REJECT\n\n"
)

// TestNonProxySectionDoesNotSwallowFollowingNodes 覆盖「非代理 INI 段之后节点被静默丢弃」的回归。
// 只做了一件事：段内的非节点行照旧跳过，但明显是节点的那一行会把段状态复位并正常解析。
func TestNonProxySectionDoesNotSwallowFollowingNodes(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  int
	}{
		{"纯链接（无段）", stickyLinks, 3},
		{"段后链接", stickyINIHead + stickyLinks, 3},
		{"纯 flow 对象（无段）", stickyFlows, 2},
		{"段后 flow 对象", stickyINIHead + stickyFlows, 2},
		{"纯 host:port（无段）", stickyHostPort, 2},
		{"段后 host:port", stickyINIHead + stickyHostPort, 2},
		{"链接 + 段 + 链接", stickyLinks + stickyINIHead + stickyLinks, 6},
		{"proxies 块 + 段 + 链接", "proxies:\n  - {name: Y1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: p}\n" + stickyINIHead + stickyLinks, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := ParseContentOrderPreserving([]byte(tc.input), "test.txt", false, nil)
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if len(entries) != tc.want {
				var names []string
				for _, e := range entries {
					names = append(names, e.Name)
				}
				t.Fatalf("解析出 %d 行, want %d; names=%v", len(entries), tc.want, names)
			}
		})
	}
}

// TestSurgeRulesAreNotMistakenForNodes 确认 Surge/Loon 的规则行不会被当成节点。
func TestSurgeRulesAreNotMistakenForNodes(t *testing.T) {
	cfg := "[Proxy]\n" +
		"P1 = ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=p\n" +
		"P2 = trojan, 1.2.3.5, 443, password=p\n\n" +
		"[Proxy Group]\n" +
		"PROXY = select, P1, P2\n\n" +
		"[Rule]\n" +
		"DOMAIN-SUFFIX,example.com,PROXY\n" +
		"URL-REGEX,^http://ads\\.example\\.com/,REJECT\n" +
		"IP-CIDR,1.2.3.4/32,DIRECT,no-resolve\n" +
		"AND,((DOMAIN,a.com),(NETWORK,UDP)),REJECT\n" +
		"HOST,example.com,DNS\n"

	entries, err := ParseContentOrderPreserving([]byte(cfg), "surge.conf", false, nil)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(entries) != 2 {
		var got []string
		for _, e := range entries {
			got = append(got, fmt.Sprintf("%s(%s)", e.Name, e.Type))
		}
		t.Fatalf("Surge 配置解析出 %d 行, want 2（只应包含 [Proxy] 段的两条）: %v", len(entries), got)
	}
}

// TestLooksLikeNodeLineRejectsRuleShapes 直接锁住判定函数本身，避免以后放宽带宽把规则行放进来。
func TestLooksLikeNodeLineRejectsRuleShapes(t *testing.T) {
	accept := []string{
		"vless://uuid@host:443#n1",
		"ss://abc@1.2.3.4:8388#n2",
		"{name: X01, type: ss, server: 1.2.3.4, port: 443}",
		"1.2.3.4:8388",
		"- trojan://pw@example.com:443#n3",
	}
	reject := []string{
		"DOMAIN-SUFFIX,example.com,DIRECT",
		"URL-REGEX,^http://ads\\.example\\.com/,REJECT",
		"IP-CIDR,1.2.3.4/32,DIRECT,no-resolve",
		"P1 = ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=p",
		"loglevel=notify",
		"",
	}
	for _, s := range accept {
		if !looksLikeNodeLine([]byte(s)) {
			t.Errorf("looksLikeNodeLine(%q) = false, want true", s)
		}
	}
	for _, s := range reject {
		if looksLikeNodeLine([]byte(s)) {
			t.Errorf("looksLikeNodeLine(%q) = true, want false", s)
		}
	}
}
