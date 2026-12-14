package parser

import "testing"

// TestEnsureSchemeMatchesValidate 覆盖 B8：-validate 用 https 补齐后校验，
// 运行时必须用同一套规则，否则「校验通过」的裸域名实际会按 http 拉取（凭据明文过链路）。
func TestEnsureSchemeMatchesValidate(t *testing.T) {
	cases := map[string]string{
		// 显式协议原样保留
		"https://example.com/sub": "https://example.com/sub",
		"http://example.com/sub":  "http://example.com/sub",
		// 本机地址保留 http，方便本地面板与自建订阅
		"127.0.0.1:8080/sub":    "http://127.0.0.1:8080/sub",
		"localhost:8080/sub":    "http://localhost:8080/sub",
		"localhost/sub":         "http://localhost/sub",
		"[::1]:9000/sub":        "http://[::1]:9000/sub",
		"127.0.0.1/sub?token=x": "http://127.0.0.1/sub?token=x",
		// 其余裸域名一律 https（订阅 token 不允许默认明文传输）
		"example.com/sub?token=abc":     "https://example.com/sub?token=abc",
		"raw.githubusercontent.com/a/b": "https://raw.githubusercontent.com/a/b",
		"github.com/a/b":                "https://github.com/a/b",
		"127.example.com/sub":           "https://127.example.com/sub",
		"127.0.0.1.example.com/sub":     "https://127.0.0.1.example.com/sub",
		"127.123.1.2:80/sub":             "http://127.123.1.2:80/sub",
		"[::ffff:127.0.0.1]:8080/sub":   "http://[::ffff:127.0.0.1]:8080/sub",
		"user:pass@127.example.com/sub":  "https://user:pass@127.example.com/sub",
		"sub.example.com:8443/x":        "https://sub.example.com:8443/x",
		"  example.com/x  ":             "https://example.com/x",
	}
	for in, want := range cases {
		if got := EnsureScheme(in); got != want {
			t.Errorf("EnsureScheme(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestEnsureSchemeIsIdempotent 补齐后再补齐不应重复加协议头（loader 会对同一串处理多次）。
func TestEnsureSchemeIsIdempotent(t *testing.T) {
	for _, in := range []string{"example.com/x", "127.0.0.1:1/x", "localhost/x"} {
		once := EnsureScheme(in)
		if twice := EnsureScheme(once); twice != once {
			t.Errorf("not idempotent for %q: %q -> %q", in, once, twice)
		}
	}
}
