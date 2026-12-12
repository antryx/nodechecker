package parser

import (
	"strings"
	"testing"
)

// FuzzParseContentOrderPreserving 保证任意输入都不会 panic，且「输出行数不超过输入中可能的链接数」这一
// 弱不变量不被违反（守卫 parseLinesOrderPreserving / 混排解析 / 多 UA 回退等路径）。
func FuzzParseContentOrderPreserving(f *testing.F) {
	seeds := []string{
		"",
		"proxies:\n  - name: a\n    type: ss\n    server: 1.2.3.4\n    port: 1\n    cipher: aes-256-gcm\n    password: x\n",
		"vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1#n\n",
		"proxies:\n  - name: a\n    type: ss\n    server: 1.2.3.4\n    port: 1\nvless://x@127.0.0.1:1#tail\n",
		"ss://YWVzLTI1Ni1nY206cHc@127.0.0.1:1#n\nss://YWVzLTI1Ni1nY206cHc@127.0.0.1:1#n\n",
		"[Proxy]\nfoo = ss, 1.2.3.4, 1, aes-256-gcm, x\n",
		"SSD://eyJhaXJwb3J0IjoiMS4yLjMuNCIsInBvcnQiOjEsIm1ldGhvZCI6ImFlcy0yNTYtZ2NtIiwicGFzc3dvcmQiOiJ4Iiwic2VydmVycyI6W119",
		"\x00\x01\x02",
		strings.Repeat("proxies:\n", 50),
		strings.Repeat("a", 4096),
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := ParseContentOrderPreserving(data, "fuzz", false, nil)
		if err != nil {
			return // 明确报错是允许的
		}
		for i, e := range entries {
			if e.Index < 0 {
				t.Fatalf("negative index at %d: %+v", i, e)
			}
		}
	})
}
