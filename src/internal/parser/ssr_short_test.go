package parser

import (
	"encoding/base64"
	"fmt"
	"testing"
)

func TestSSRBase64ShortFields(t *testing.T) {
	for _, password := range []string{"a", "ab", "abc", "密码"} {
		for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
			encoded := enc.EncodeToString([]byte(password))
			raw := fmt.Sprintf("example.com:1234:origin:aes-128-cfb:plain:%s/?remarks=%s", encoded, encoded)
			link := "ssr://" + base64.RawURLEncoding.EncodeToString([]byte(raw))
			node := ParseSSRURI(link)
			if node == nil || node["password"] != password || node["name"] != password {
				t.Fatalf("password %q encoded %q: got %v", password, encoded, node)
			}
		}
	}
	if got := decodeSSRField("not!base64"); got != "not!base64" {
		t.Fatalf("invalid encoding should remain unchanged, got %q", got)
	}
}
