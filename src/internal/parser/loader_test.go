package parser

import (
	"encoding/base64"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestClashYAMLStrictOneToOnePreservation(t *testing.T) {
	yamlContent := `
proxies:
  - name: "套餐到期：长期有效"
    type: ss
    server: 127.0.0.1
    port: 10001
    cipher: aes-256-gcm
    password: "pass"
  - name: "剩余流量：975.15 GB"
    type: ss
    server: 127.0.0.1
    port: 10001
    cipher: aes-256-gcm
    password: "pass"
  - name: "JP日本东京01-AnyTLS"
    type: anytls
    server: jp.example.com
    port: 443
    password: "secret"
    sni: jp.example.com
  - name: "JP日本东京02-同入口不同名"
    type: anytls
    server: jp.example.com
    port: 443
    password: "secret"
    sni: jp.example.com
  - name: "US美国VLESS-Reality"
    type: vless
    server: us.example.com
    port: 443
    uuid: "00000000-0000-0000-0000-000000000001"
    tls: true
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: "j42_test_public_key_value_1234567890"
      short-id: "01ab"
  - name: "DIRECT"
    type: direct
`
	entries, err := ParseContentOrderPreserving([]byte(yamlContent), "test.yaml", false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// DIRECT 策略动作被排除，其余 5 个节点（含两个同 IP/端口的到期流量节点、两个同入口 AnyTLS 节点）必须 100% 原序保留
	if len(entries) != 5 {
		t.Fatalf("expected 5 nodes (strict 1:1 without dedup), got %d", len(entries))
	}

	wantNames := []string{
		"套餐到期：长期有效",
		"剩余流量：975.15 GB",
		"JP日本东京01-AnyTLS",
		"JP日本东京02-同入口不同名",
		"US美国VLESS-Reality",
	}
	wantTypes := []string{"ss", "ss", "anytls", "anytls", "vless"}

	for i := range entries {
		if entries[i].Name != wantNames[i] {
			t.Errorf("row %d: got name %q, want %q", i, entries[i].Name, wantNames[i])
		}
		if entries[i].Type != wantTypes[i] {
			t.Errorf("row %d: got type %q, want %q", i, entries[i].Type, wantTypes[i])
		}
		if entries[i].ParseError != "" {
			t.Errorf("row %d: unexpected ParseError: %s", i, entries[i].ParseError)
		}
	}
}

func TestSurfboardAndSurgeModernProtocols(t *testing.T) {
	surfboardConf := `[General]
loglevel = notify

[Proxy]
DIRECT = direct
REJECT = reject
HK香港SS = ss, hk.example.com, 8388, encrypt-method=aes-128-gcm, password=pass, obfs=tls, obfs-host=bing.com
JP日本AnyTLS = anytls, jp.example.com, 443, password=mysecret, sni=jp.example.com, skip-cert-verify=true
SG新加坡Hy2 = hysteria2, sg.example.com, 8443, password=hy2pass, sni=sg.example.com, download-bandwidth=200
TW台湾TUIC = tuic, tw.example.com, 443, uuid=00000000-0000-0000-0000-000000000002, password=tuicpass, alpn=h3

[Proxy Group]
Proxy = select, HK香港SS, JP日本AnyTLS
`
	entries, err := ParseContentOrderPreserving([]byte(surfboardConf), "surfboard.conf", false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 proxy nodes from Surfboard config, got %d", len(entries))
	}
	wantTypes := []string{"ss", "anytls", "hysteria2", "tuic"}
	for i, wt := range wantTypes {
		if entries[i].Type != wt {
			t.Errorf("entry %d (%s): got type %q, want %q", i, entries[i].Name, entries[i].Type, wt)
		}
	}
}

func TestBase64AndBrokenNodePreservation(t *testing.T) {
	rawLinks := "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:8388#NodeA\n" +
		"anytls://secret@5.6.7.8:443?sni=example.com#NodeB\n" +
		"vmess://THIS_IS_CORRUPTED_BASE64#BrokenNodeC\n" +
		"hysteria2://pass@9.10.11.12:443?sni=example.com#NodeD\n"

	b64 := base64.StdEncoding.EncodeToString([]byte(rawLinks))
	cfg := config.DefaultConfig()
	cfg.Inputs.ManualNodes = []string{b64}

	groups, _ := ParseSources(cfg.Inputs)
	if len(groups) != 1 {
		t.Fatalf("expected one manual source, got %d", len(groups))
	}
	entries := groups[0].Entries
	if len(entries) != 4 {
		t.Fatalf("expected all 4 nodes (including broken one) preserved in order, got %d", len(entries))
	}
	if entries[2].Name != "BrokenNodeC" || entries[2].ParseError == "" {
		t.Errorf("expected BrokenNodeC to retain its slot with ParseError, got %+v", entries[2])
	}
}

func TestClashDuplicateNamesAndMalformedEntriesPreserved(t *testing.T) {
	data := []byte(`proxies:
  - {name: repeat, type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: p}
  - {name: repeat, type: anytls, server: example.com, port: 443, password: p}
  - {name: broken, type: vless, server: example.com, port: invalid}
  - {name: last, type: trojan, server: example.com, port: 443, password: p}
`)
	entries, err := ParseContentOrderPreserving(data, "test.yaml", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"repeat", "repeat", "broken", "last"}
	if len(entries) != len(names) {
		t.Fatalf("got %d entries, want %d", len(entries), len(names))
	}
	for i, name := range names {
		if entries[i].Name != name {
			t.Errorf("entry %d: got %q want %q", i, entries[i].Name, name)
		}
	}
	if entries[2].ParseError == "" {
		t.Errorf("broken entry should retain a parse error")
	}
}

func TestInlineBase64PaddingAndPlusName(t *testing.T) {
	raw := "ss://YWVzLTEyOC1nY206cA==@example.com:443#inner\n"
	for len(raw)%3 == 0 {
		raw += "\n"
	}
	b := base64.StdEncoding.EncodeToString([]byte(raw))
	data := "ss://YWVzLTEyOC1nY206cA==@example.com:443#HK+01\n" + b + "\n"
	entries, err := ParseContentOrderPreserving([]byte(data), "test", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name != "HK+01" || entries[1].Name != "inner" {
		t.Fatalf("entries: %+v", entries)
	}
}

func TestMalformedBracketRowsRemainInOrder(t *testing.T) {
	data := `[General]
loglevel = notify
[Proxy]
DIRECT = direct
first = http, example.com, 80
bad-port = http, example.com, invalid, password=secret
missing-host = trojan, , 443
missing-port = socks5, example.com
unknown = imaginary, example.com, invalid
last = http, example.org, 8080
[Proxy Group]
Group = select, first, last
[server_local]
http=example.com:bad, tag=quanx-broken, password=secret
`
	entries, err := ParseContentOrderPreserving([]byte(data), "test", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"first", "bad-port", "missing-host", "missing-port", "unknown", "last", "quanx-broken"}
	if len(entries) != len(want) {
		t.Fatalf("got %d entries: %+v", len(entries), entries)
	}
	for i, name := range want {
		if entries[i].Name != name {
			t.Errorf("entry %d name %q, want %q", i, entries[i].Name, name)
		}
		broken := i != 0 && i != 5
		if (entries[i].ParseError != "") != broken {
			t.Errorf("entry %d error %q, broken=%v", i, entries[i].ParseError, broken)
		}
		if broken && entries[i].RawConfig != nil {
			t.Errorf("broken entry %d retained credentials", i)
		}
	}
}

func TestNormalizeRawNetworkAndAllowInsecureAndFlagMetaURL(t *testing.T) {
	data := []byte(`proxies:
  - {"type":"vless","name":"raw-node","server":"example.com","port":443,"uuid":"00000000-0000-0000-0000-000000000001","network":"raw","tls":true}
  - {"type":"anytls","name":"insec-node","server":"example.com","port":443,"password":"p","allowInsecure":"1"}
`)
	entries, err := ParseContentOrderPreserving(data, "test.yaml", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	if got := entries[0].RawConfig["network"]; got != "tcp" {
		t.Errorf("raw network = %v, want tcp", got)
	}
	if got, _ := entries[1].RawConfig["skip-cert-verify"].(bool); !got {
		t.Errorf("allowInsecure should set skip-cert-verify=true, got %#v", entries[1].RawConfig["skip-cert-verify"])
	}

	if got, ok := appendFlagMetaURL("https://example.com/sub?token=1#my-sub"); !ok || got != "https://example.com/sub?token=1&flag=meta#my-sub" {
		t.Errorf("appendFlagMetaURL with fragment = %q, ok=%v", got, ok)
	}
	if _, ok := appendFlagMetaURL("https://example.com/sub?flag=clash#frag"); ok {
		t.Error("expected false when flag= already present")
	}
}
