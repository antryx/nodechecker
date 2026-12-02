package parser

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

const encodingSampleYAML = "proxies:\n  - {name: 香港 01, type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: pass}\n"

func encodeUTF16ForTest(s string, little, bom bool) []byte {
	var b bytes.Buffer
	if bom {
		if little {
			b.Write(utf16LEBOM)
		} else {
			b.Write(utf16BEBOM)
		}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		hi, lo := byte(u>>8), byte(u)
		if little {
			b.Write([]byte{lo, hi})
		} else {
			b.Write([]byte{hi, lo})
		}
	}
	return b.Bytes()
}

func encodeGB18030ForTest(t *testing.T, s string) []byte {
	t.Helper()
	out, err := io.ReadAll(transform.NewReader(strings.NewReader(s), simplifiedchinese.GB18030.NewEncoder()))
	if err != nil {
		t.Fatalf("GB18030 encode: %v", err)
	}
	return out
}

func TestDecodeTextPassthroughAndBOM(t *testing.T) {
	raw := []byte(encodingSampleYAML)
	if out := decodeText(raw); !bytes.Equal(out, raw) {
		t.Errorf("valid UTF-8 should be returned unchanged, got %q", out)
	}
	withBOM := append([]byte{0xEF, 0xBB, 0xBF}, encodingSampleYAML...)
	if out := decodeText(withBOM); string(out) != encodingSampleYAML {
		t.Errorf("UTF-8 BOM should be stripped, got %q", out)
	}
	if out := decodeText(nil); len(out) != 0 {
		t.Errorf("nil input should stay empty, got %q", out)
	}
	if out := decodeText([]byte("a")); string(out) != "a" {
		t.Errorf("single byte input should be unchanged, got %q", out)
	}
}

func TestDecodeTextUTF16(t *testing.T) {
	cases := []struct {
		name   string
		little bool
		bom    bool
	}{
		{"LE with BOM (记事本「Unicode」)", true, true},
		{"BE with BOM", false, true},
		{"LE without BOM", true, false},
		{"BE without BOM", false, false},
	}
	for _, tc := range cases {
		raw := encodeUTF16ForTest(encodingSampleYAML, tc.little, tc.bom)
		if utf8.Valid(raw) && !tc.bom {
			t.Fatalf("%s: sample unexpectedly valid UTF-8, heuristic path untested", tc.name)
		}
		if out := decodeText(raw); string(out) != encodingSampleYAML {
			t.Errorf("%s: decoded = %q", tc.name, out)
		}
	}
}

func TestGuessUTF16Order(t *testing.T) {
	le := encodeUTF16ForTest("proxies:\n  - name: x\n", true, false)
	if little, ok := guessUTF16Order(le); !ok || !little {
		t.Errorf("UTF-16 LE without BOM: got (little=%v, ok=%v), want (true, true)", little, ok)
	}
	be := encodeUTF16ForTest("proxies:\n  - name: x\n", false, false)
	if little, ok := guessUTF16Order(be); !ok || little {
		t.Errorf("UTF-16 BE without BOM: got (little=%v, ok=%v), want (false, true)", little, ok)
	}
	if _, ok := guessUTF16Order([]byte(encodingSampleYAML)); ok {
		t.Error("UTF-8 text must not be treated as UTF-16")
	}
	if _, ok := guessUTF16Order([]byte{0, 0, 1}); ok {
		t.Error("input shorter than 4 bytes must not be treated as UTF-16")
	}
	// 二进制数据：NUL 密度低，不应误判
	bin := make([]byte, 0, 256)
	for i := 0; i < 256; i++ {
		bin = append(bin, byte(i))
	}
	if _, ok := guessUTF16Order(bin); ok {
		t.Error("binary data with sparse NULs must not be treated as UTF-16")
	}
}

func TestDecodeTextGB18030(t *testing.T) {
	raw := encodeGB18030ForTest(t, encodingSampleYAML)
	if utf8.Valid(raw) {
		t.Fatal("GB18030 sample with Chinese name should not be valid UTF-8")
	}
	if out := decodeText(raw); string(out) != encodingSampleYAML {
		t.Errorf("GB18030 decoded = %q", out)
	}
}

func TestParseContentOrderPreservingDetectsEncoding(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"UTF-16 LE with BOM (记事本「Unicode」)", encodeUTF16ForTest(encodingSampleYAML, true, true)},
		{"UTF-16 BE with BOM", encodeUTF16ForTest(encodingSampleYAML, false, true)},
		{"GB18030 (记事本「ANSI」)", encodeGB18030ForTest(t, encodingSampleYAML)},
	}
	for _, tc := range cases {
		entries, err := ParseContentOrderPreserving(tc.data, "encoded.yaml", false, nil)
		if err != nil || len(entries) != 1 {
			t.Errorf("%s: entries=%d err=%v", tc.name, len(entries), err)
			continue
		}
		if entries[0].Name != "香港 01" || entries[0].Type != "ss" || entries[0].Server != "1.2.3.4:443" {
			t.Errorf("%s: entry = %+v", tc.name, entries[0])
		}
	}

	// UTF-16 编码的分享链接列表（base64 / 链接解析前必须先转码）
	links := "ss://YWVzLTEyOC1nY206cGFzcw==@1.2.3.4:443#%E9%A6%99%E6%B8%AF%2001\ntrojan://pass@5.6.7.8:443?sni=example.com#HK\n"
	entries, err := ParseContentOrderPreserving(encodeUTF16ForTest(links, true, true), "links.txt", false, nil)
	if err != nil || len(entries) != 2 {
		t.Fatalf("UTF-16 link list: entries=%d err=%v", len(entries), err)
	}
	if entries[0].Type != "ss" || entries[1].Type != "trojan" || entries[0].ParseError != "" || entries[1].ParseError != "" {
		t.Errorf("UTF-16 link list parsed wrongly: %+v", entries)
	}
}
