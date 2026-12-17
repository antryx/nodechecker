package parser

import (
	"fmt"
	"os"
	"testing"
)

// benchParse 用真实订阅固件测端到端解析开销。
// 关注点：Base64 解包、逐行解析、混排分段这些都在热路径上，
// 改解析器时应确认不是靠「多扫几遍」换来的正确性。
func benchParse(b *testing.B, fixture string) {
	raw, err := os.ReadFile("testdata/" + fixture)
	if err != nil {
		b.Skipf("fixture missing: %v", err)
	}
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		entries, err := ParseContentOrderPreserving(raw, "https://example.com/sub", false, nil)
		if err != nil {
			b.Fatalf("parse: %v", err)
		}
		if len(entries) == 0 {
			b.Fatal("no entries")
		}
	}
}

func BenchmarkParseBase64Subscription(b *testing.B) { benchParse(b, "v2rayfree_sub.b64") }
func BenchmarkParseClashYAML(b *testing.B)          { benchParse(b, "shaoyouvip_all.yaml") }

// BenchmarkMixedProxiesAndLinks 针对 B6 修复后的混排分段路径：
// 不应因为「块内块外都要解析」而出现平方级退化。
func BenchmarkMixedProxiesAndLinks(b *testing.B) {
	var raw []byte
	for i := 0; i < 100; i++ {
		raw = append(raw, []byte("vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1#n\n")...)
	}
	raw = append(raw, []byte("proxies:\n  - name: a\n    type: ss\n    server: 1.2.3.4\n    port: 1\n    cipher: aes-256-gcm\n    password: x\n")...)
	for i := 0; i < 100; i++ {
		raw = append(raw, []byte("trojan://pw@127.0.0.1:2#m\n")...)
	}
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if entries, err := ParseContentOrderPreserving(raw, "bench", false, nil); err != nil || len(entries) != 201 {
			t.Fatalf("entries=%d want 201 err=%v", len(entries), err)
		}
	}
}

// BenchmarkEnsureScheme 覆盖改动过的 scheme 补全（含 net.SplitHostPort 调用）。
func BenchmarkEnsureScheme(b *testing.B) {
	for range b.N {
		_ = EnsureScheme("example.com/sub?token=abc")
	}
}

// BenchmarkMixedProxiesAndLinksScaling 验证 B6 修复没有引入平方级退化：
// 链接数翻倍时，耗时应当近似线性增长（而非 4 倍）。
func BenchmarkMixedProxiesAndLinksScaling(b *testing.B) {
	for _, n := range []int{50, 100, 200, 400} {
		var raw []byte
		for range n {
			raw = append(raw, []byte("vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1#n\n")...)
		}
		raw = append(raw, []byte("proxies:\n  - name: a\n    type: ss\n    server: 1.2.3.4\n    port: 1\n    cipher: aes-256-gcm\n    password: x\n")...)
		for range n {
			raw = append(raw, []byte("trojan://pw@127.0.0.1:2#m\n")...)
		}
		b.Run(fmt.Sprintf("links=%d", n), func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if entries, err := ParseContentOrderPreserving(raw, "scale", false, nil); err != nil || len(entries) != 2*n+1 {
					t.Fatalf("entries=%d want %d err=%v", len(entries), 2*n+1, err)
				}
			}
		})
	}
}
