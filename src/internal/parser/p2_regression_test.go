package parser

import (
	"math"
	"testing"

	"github.com/goccy/go-json"
)

func TestP2ToIntPortRejectsFractionalNonFiniteAndOverflow(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want int
	}{
		{"float64 fractional", float64(443.9), 0},
		{"float32 fractional", float32(80.5), 0},
		{"NaN", math.NaN(), 0},
		{"PosInf", math.Inf(1), 0},
		{"NegInf", math.Inf(-1), 0},
		{"uint64 overflow", uint64(math.MaxInt) + 1, 0},
		{"string fractional", "443.9", 0},
		{"string trailing dot", "443.", 0},
		{"string leading dot", ".0", 0},
		{"float64 exact", float64(443.0), 443},
		{"string exact .0", "443.0", 443},
		{"uint64 valid", uint64(8443), 8443},
		{"json.Number valid", json.Number("443"), 443},
		{"json.Number fractional", json.Number("443.5"), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ToIntPort(tc.in); got != tc.want {
				t.Fatalf("ToIntPort(%v) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}
}

func TestP2MieruDropsPortWhenPortRangeSet(t *testing.T) {
	raw := []byte(`{"outbounds":[{"type":"mieru","tag":"m1","server":"example.com","server_port":8443,"port_range":"8444-8450","username":"u","password":"p","transport":"TCP"}]}`)
	entries, err := ParseContentOrderPreserving(raw, "test", false, nil)
	if err != nil || len(entries) != 1 || entries[0].ParseError != "" {
		t.Fatalf("parse failed: entries=%+v err=%v", entries, err)
	}
	if _, hasPort := entries[0].RawConfig["port"]; hasPort {
		t.Fatalf("mieru node must drop port when port-range is set: %+v", entries[0].RawConfig)
	}
	if got := entries[0].RawConfig["port-range"]; got != "8444-8450" {
		t.Fatalf("expected port-range=8444-8450, got %v", got)
	}

	direct := map[string]any{
		"name": "m2", "type": "mieru", "server": "example.com",
		"port": 8443, "port-range": "8444-8450", "username": "u", "password": "p",
	}
	if !NormalizeNode(direct) {
		t.Fatalf("NormalizeNode rejected valid mieru node")
	}
	if _, hasPort := direct["port"]; hasPort {
		t.Fatalf("NormalizeNode kept port alongside port-range: %+v", direct)
	}
}

func TestP2WireGuardPreservesMultiplePeers(t *testing.T) {
	sb := []byte(`{"endpoints":[{"type":"wireguard","tag":"wg-sb","private_key":"priv","peers":[{"address":"a.example.com","port":51820,"public_key":"pubA","allowed_ips":["0.0.0.0/0"]},{"address":"b.example.com","port":51821,"public_key":"pubB","allowed_ips":["::/0"]}]}]}`)
	sbEntries, err := ParseContentOrderPreserving(sb, "test", false, nil)
	if err != nil || len(sbEntries) != 1 || sbEntries[0].ParseError != "" {
		t.Fatalf("sing-box wg failed: %+v %v", sbEntries, err)
	}
	sbPeers, ok := sbEntries[0].RawConfig["peers"].([]any)
	if !ok || len(sbPeers) != 2 {
		t.Fatalf("expected 2 sing-box wg peers, got %#v", sbEntries[0].RawConfig["peers"])
	}
	if sbPeers[1].(map[string]any)["server"] != "b.example.com" || sbPeers[1].(map[string]any)["public-key"] != "pubB" {
		t.Fatalf("second sing-box peer corrupted: %#v", sbPeers[1])
	}

	xr := []byte(`{"outbounds":[{"protocol":"wireguard","tag":"wg-xr","settings":{"secretKey":"priv","peers":[{"endpoint":"a.example.com:51820","publicKey":"pubA"},{"endpoint":"b.example.com:51821","publicKey":"pubB"}]}}]}`)
	xrEntries, err := ParseContentOrderPreserving(xr, "test", false, nil)
	if err != nil || len(xrEntries) != 1 || xrEntries[0].ParseError != "" {
		t.Fatalf("xray wg failed: %+v %v", xrEntries, err)
	}
	xrPeers, ok := xrEntries[0].RawConfig["peers"].([]any)
	if !ok || len(xrPeers) != 2 {
		t.Fatalf("expected 2 xray wg peers, got %#v", xrEntries[0].RawConfig["peers"])
	}
	if xrPeers[1].(map[string]any)["server"] != "b.example.com" || xrPeers[1].(map[string]any)["port"] != 51821 {
		t.Fatalf("second xray peer corrupted: %#v", xrPeers[1])
	}
}

func TestP2SurgeWSHeadersWithURLAndSemicolons(t *testing.T) {
	line := `node = trojan, example.com, 443, password=p, ws=true, ws-headers="Origin:https://example.com|User-Agent:Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"`
	entries, err := ParseContentOrderPreserving([]byte(line), "test", false, nil)
	if err != nil || len(entries) != 1 || entries[0].ParseError != "" {
		t.Fatalf("surge line with :// in ws-headers failed: %+v %v", entries, err)
	}
	wsOpts, _ := entries[0].RawConfig["ws-opts"].(map[string]any)
	hdrs, _ := wsOpts["headers"].(map[string]any)
	if hdrs["Origin"] != "https://example.com" {
		t.Fatalf("unexpected Origin header: %#v", hdrs)
	}
	wantUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
	if hdrs["User-Agent"] != wantUA {
		t.Fatalf("User-Agent truncated: got %q want %q", hdrs["User-Agent"], wantUA)
	}

	parsed, ok := parseHeadersValue("Host:example.com; User-Agent:Mozilla/5.0 (X11; Linux x86_64); X-Test:a;b").(map[string]any)
	if !ok || parsed["Host"] != "example.com" || parsed["User-Agent"] != "Mozilla/5.0 (X11; Linux x86_64)" || parsed["X-Test"] != "a;b" {
		t.Fatalf("unexpected semicolon header parse: %#v", parsed)
	}
}

func TestP2SingleLineSingBoxJSON(t *testing.T) {
	standalone := `{"type":"vless","tag":"sb1","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}`
	entries, err := ParseContentOrderPreserving([]byte(standalone), "test", false, nil)
	if err != nil || len(entries) != 1 || entries[0].ParseError != "" {
		t.Fatalf("standalone sing-box JSON failed: %+v %v", entries, err)
	}
	if entries[0].Name != "sb1" || entries[0].RawConfig["port"] != 443 || entries[0].RawConfig["server"] != "example.com" {
		t.Fatalf("unexpected standalone sing-box entry: %+v", entries[0])
	}

	mixed := "ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.1:8388#s1\n" + standalone
	mEntries, err := ParseContentOrderPreserving([]byte(mixed), "test", false, nil)
	if err != nil || len(mEntries) != 2 || mEntries[1].ParseError != "" {
		t.Fatalf("mixed list sing-box JSON failed: %+v %v", mEntries, err)
	}
	if mEntries[1].Name != "sb1" || mEntries[1].RawConfig["port"] != 443 {
		t.Fatalf("unexpected mixed sing-box entry: %+v", mEntries[1])
	}
}
