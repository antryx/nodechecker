package parser

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
)

func TestBatch2TopLevelArrayAndMixedBlocks(t *testing.T) {
	// B2-BUG-01 + B2-BUG-31
	raw := []byte(`[{"type":"ss","tag":"sb1","server":"a.example","server_port":443,"method":"aes-128-gcm","password":"p"},{"type":"http","server":"b.example","port":99999},{"type":"http","server":"c.example","port":99999}]`)
	es, err := ParseContentOrderPreserving(raw, "s", false, nil)
	if err != nil || len(es) != 3 {
		t.Fatalf("got len=%d err=%v entries=%+v", len(es), err, es)
	}
	if es[0].ParseError != "" || es[0].Name != "sb1" || es[0].RawConfig["port"] != 443 {
		t.Fatalf("sing-box item in top-level array failed: %+v", es[0])
	}
	if es[1].Name != "未命名节点-2" || es[2].Name != "未命名节点-3" {
		t.Fatalf("expected distinct slot numbers 2/3, got %q / %q", es[1].Name, es[2].Name)
	}

	// B2-BUG-02
	mixedKV := []byte("A = http, a.example, 80\nproxies:\n  - {name: B, type: http, server: b.example, port: 80}\n")
	es2, err := ParseContentOrderPreserving(mixedKV, "s", false, nil)
	if err != nil || len(es2) != 2 || es2[0].Name != "A" || es2[1].Name != "B" {
		t.Fatalf("mixed KV + proxies failed: len=%d err=%v %+v", len(es2), err, es2)
	}

	// B2-BUG-03
	unindented := []byte("proxies:\n- name: A\n  type: http\n  server: a.example\n  port: 80\nhttp://u:p@b.example:80#B\n")
	es3, err := ParseContentOrderPreserving(unindented, "s", false, nil)
	if err != nil || len(es3) != 2 || es3[0].Name != "A" || es3[1].Name != "B" {
		t.Fatalf("unindented YAML list failed: len=%d err=%v %+v", len(es3), err, es3)
	}

	// B2-BUG-04
	ssdJS := `{"airport":"t","port":443,"encryption":"aes-128-gcm","password":"p","servers":[{"server":"a.example","remarks":"ok1"},"bad",{"server":"b.example","remarks":"ok2"}]}`
	es4 := parseSSDURI("ssd://"+base64.StdEncoding.EncodeToString([]byte(ssdJS)), "s")
	if len(es4) != 3 || es4[0].ParseError != "" || es4[0].Name != "ok1" || es4[1].ParseError == "" || es4[2].ParseError != "" || es4[2].Name != "ok2" {
		t.Fatalf("bad SSD element broke siblings: %+v", es4)
	}

	// B2-BUG-05
	yamlDoc := []byte("---\n{\"proxies\":[{\"name\":\"A\",\"type\":\"http\",\"server\":\"a.example\",\"port\":80}]}\n")
	if !looksStructured(yamlDoc) {
		t.Fatal("looksStructured rejected YAML document with --- marker")
	}
	es5, err := ParseContentOrderPreserving(yamlDoc, "s", false, nil)
	if err != nil || len(es5) != 1 || es5[0].Name != "A" {
		t.Fatalf("--- JSON doc failed: len=%d err=%v %+v", len(es5), err, es5)
	}

	// B2-CON-01
	srvSec := []byte("[Server]\nA = http, a.example, 80\n")
	es6, err := ParseContentOrderPreserving(srvSec, "s", false, nil)
	if err != nil || len(es6) != 1 || es6[0].Name != "A" {
		t.Fatalf("[Server] section filtered out: len=%d err=%v %+v", len(es6), err, es6)
	}
}

func TestBatch2RemoteFetchAndBudget(t *testing.T) {
	// B2-BUG-06: non-retryable fallback error keeps previously parsed invalid placeholder rows
	var calls atomic.Int32
	s6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte("vless://broken#B1\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s6.Close()
	cfg6 := config.InputsConfig{SubTimeoutSec: 5, SubUserAgent: "ua1", AllowPrivateHosts: true}
	var st6 ProbeResult
	es6, err := loadFromRemoteURLStatus(s6.URL+"/x", cfg6, nil, &st6)
	if err != nil || len(es6) != 1 || es6[0].Name != "B1" || st6.StatusCode != http.StatusOK {
		t.Fatalf("B2-BUG-06 failed: err=%v len=%d status=%d %+v", err, len(es6), st6.StatusCode, es6)
	}

	// B2-CON-09: the final flag=meta fallback must supply both the error and
	// status, and failed HTTP attempts must count toward the retry total. The
	// identical [] responses are deduplicated without stopping the remaining UA candidates.
	s9 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("flag") == "meta" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	}))
	defer s9.Close()
	var st9 ProbeResult
	_, err = loadFromRemoteURLStatus(s9.URL+"/y", cfg6, nil, &st9)
	if err == nil || !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), "已用 5 个 UA 尝试") || st9.StatusCode != http.StatusInternalServerError {
		t.Fatalf("B2-CON-09 failed: status=%d err=%v", st9.StatusCode, err)
	}

	// With no successful response, do not claim a 0.0 MB download merely
	// because the failed attempts were counted.
	s10 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer s10.Close()
	var st10 ProbeResult
	_, err = loadFromRemoteURLStatus(s10.URL+"/z?flag=meta", cfg6, nil, &st10)
	if err == nil || err.Error() != "HTTP 状态码 503" || st10.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("failed-attempt error mismatch: status=%d err=%v", st10.StatusCode, err)
	}

	// B2-BUG-07: streaming byte budget stops reading once shared cap is exceeded
	var shared atomic.Int64
	shared.Store(8)
	br := &providerBudgetReader{r: bytes.NewReader(bytes.Repeat([]byte("a"), 10)), total: &shared, limit: 12}
	buf := make([]byte, 10)
	if _, err := br.Read(buf); err == nil {
		t.Fatal("expected streaming providerBudgetReader to fail when crossing byte limit")
	}

	// B2-BUG-08: provider budget timer starts lazily on first fetcher call
	bCfg := config.InputsConfig{SubTimeoutSec: 1}
	budget, cancel := newProviderBudget(bCfg)
	defer cancel()
	if budget.ctx != nil {
		t.Fatal("provider budget context started eagerly before first fetch")
	}

	// B2-BUG-09: huge timeout clamps cleanly instead of overflowing to negative duration
	if d := providerBudgetDuration(math.MaxInt); d != 90*time.Second {
		t.Fatalf("providerBudgetDuration(MaxInt) = %v, want 90s", d)
	}
	if _, err := fetchWithPolicyStatus("http://127.0.0.1:1/nonexistent", "ua", math.MaxInt, "", false, true, nil); err != nil {
		if strings.Contains(err.Error(), "deadline exceeded") {
			t.Fatalf("huge timeout overflowed to immediate deadline: %v", err)
		}
	}

	// B2-BUG-10: out-of-range sub_proxy port rejected
	if err := ValidateSubscriptionProxy("http://proxy.example:65536"); err == nil {
		t.Fatal("expected port 65536 rejected")
	}
	if err := ValidateSubscriptionProxy("http://proxy.example:0"); err == nil {
		t.Fatal("expected port 0 rejected")
	}
	if err := ValidateSubscriptionProxy("http://proxy.example:8080"); err != nil {
		t.Fatalf("expected valid proxy port accepted, got %v", err)
	}

	// B2-CON-10: proxy config error is non-retryable; CONNECT 503 is retryable; CONNECT 407 is non-retryable
	_, pErr := parseSubscriptionProxy("http://")
	if !isNonRetryableSubError(pErr) {
		t.Fatalf("expected invalid sub_proxy error non-retryable: %v", pErr)
	}
	if isNonRetryableSubError(&proxyConnectStatusError{statusCode: http.StatusServiceUnavailable}) {
		t.Fatal("expected CONNECT 503 retryable")
	}
	if !isNonRetryableSubError(&proxyConnectStatusError{statusCode: http.StatusProxyAuthRequired}) {
		t.Fatal("expected CONNECT 407 non-retryable")
	}

	// B2-BUG-11 + B2-CON-08
	if got := EnsureScheme("example.com/sub?next=https://other.example/a"); !strings.HasPrefix(got, "https://") {
		t.Fatalf("EnsureScheme skipped bare host with URL in query: %q", got)
	}
	prov := ExtractClashProviderURLs(map[string]any{
		"proxy-providers": map[string]any{
			"p1": map[string]any{"url": "192.0.2.20:8080/sub"},
		},
	})
	if len(prov) != 1 || prov[0] != "https://192.0.2.20:8080/sub" {
		t.Fatalf("ExtractClashProviderURLs dropped bare host:port: %v", prov)
	}

	// B2-BUG-12
	if got, ok := appendFlagMetaURL("https://example.com/sub?myflag=1"); !ok || !strings.Contains(got, "&flag=meta") {
		t.Fatalf("appendFlagMetaURL fooled by myflag=1: ok=%v got=%q", ok, got)
	}
	if _, ok := appendFlagMetaURL("https://example.com/sub?flag=clash"); ok {
		t.Fatal("appendFlagMetaURL should not append when flag= already present")
	}

	// B2-BUG-34: alias lookup works with trimmed subscription URL
	s34 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("http://u:p@a.example:80#N\n"))
	}))
	defer s34.Close()
	groups, warns := ParseSources(config.InputsConfig{
		Subscriptions: []string{"  " + s34.URL + "/sub  "},
		SourceNames:   map[string]string{s34.URL + "/sub": "my-alias"},
		SubTimeoutSec: 5,
	})
	if len(warns) != 0 || len(groups) != 1 || groups[0].Alias != "my-alias" {
		t.Fatalf("B2-BUG-34 alias mismatch: groups=%+v warns=%v", groups, warns)
	}
}

func TestBatch2ParsingNormalizationAndPerf(t *testing.T) {
	// B2-BUG-13
	if es, _ := ParseContentOrderPreserving([]byte("http=example.com:80\n"), "s", false, nil); len(es) != 1 || es[0].ParseError != "" || es[0].Type != "http" {
		t.Fatalf("B2-BUG-13 failed: %+v", es)
	}

	// B2-BUG-14
	if es, _ := ParseContentOrderPreserving([]byte("[Rule]\nDOMAIN,example.com,DIRECT\nhttp://u:p@a.example:80#HK #01\n"), "s", false, nil); len(es) != 1 || es[0].Name != "HK #01" {
		t.Fatalf("B2-BUG-14 failed: %+v", es)
	}

	// B2-BUG-15
	raw15 := []byte("http://u:p@a.example:80#A\n{\"outbounds\":[],\"endpoints\":[{\"type\":\"wireguard\",\"tag\":\"wg1\",\"address\":[\"10.0.0.2/32\"],\"private_key\":\"k\",\"peers\":[{\"address\":\"b.example\",\"port\":51820,\"public_key\":\"pk\"}]}]}\n")
	if es, _ := ParseContentOrderPreserving(raw15, "s", false, nil); len(es) != 2 || es[1].Name != "wg1" {
		t.Fatalf("B2-BUG-15 failed: %+v", es)
	}

	// B2-BUG-16
	raw16 := []byte("http://u:p@a.example:80#A\n{\"protocol\":\"vless\",\"tag\":\"bad\",\"settings\":{}}\nhttp://u:p@b.example:80#B\n")
	if es, _ := ParseContentOrderPreserving(raw16, "s", false, nil); len(es) != 3 || es[1].Name != "bad" || es[1].ParseError == "" {
		t.Fatalf("B2-BUG-16 failed: %+v", es)
	}

	// B2-BUG-17
	arr17 := []any{
		map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{},
		map[string]any{"protocol": "http", "tag": "x1", "settings": map[string]any{"servers": []any{map[string]any{"address": "a.example", "port": 80}}}},
	}
	if !isXrayOutbounds(arr17) {
		t.Fatal("B2-BUG-17: isXrayOutbounds stopped after 5 empty objects")
	}

	// B2-BUG-18
	b64 := base64.StdEncoding.EncodeToString([]byte("\xef\xbb\xbfbad1://x\rbad2://y"))
	if es, _ := ParseContentOrderPreserving([]byte("http://u:p@a.example:80#A\n"+b64+"\n"), "s", false, nil); len(es) != 3 {
		t.Fatalf("B2-BUG-18 failed: len=%d %+v", len(es), es)
	}

	// B2-BUG-19
	if es, _ := ParseContentOrderPreserving([]byte("http://user:pass@a.example:443#N1\n"), "s", false, nil); len(es) != 1 || es[0].RawConfig["tls"] != false {
		t.Fatalf("B2-BUG-19 failed: %+v", es)
	}

	// B2-BUG-20 + B2-BUG-27 + B2-BUG-30 + B2-BUG-35
	if ns := ParseBracketKVProxies([]byte("N = http, example.com, 80, , value")); len(ns) != 1 || ns[0]["username"] != nil || ns[0]["password"] != "value" {
		t.Fatalf("B2-BUG-20 failed: %#v", ns)
	}
	if ns := ParseBracketKVProxies([]byte("A = ss, a.example, 443, aes-128-gcm, dGVzdA==, udp=true")); len(ns) != 1 || ns[0]["cipher"] != "aes-128-gcm" || ns[0]["password"] != "dGVzdA==" || ns[0]["udp"] != true {
		t.Fatalf("B2-BUG-27 failed: %#v", ns)
	}
	if ns := ParseBracketKVProxies([]byte("Tokyo [01] = http, example.com, 80")); len(ns) != 1 || ns[0]["name"] != "Tokyo [01]" {
		t.Fatalf("B2-BUG-30 failed: %#v", ns)
	}
	if ns := ParseBracketKVProxies([]byte("Unknown = http, example.com, 80")); len(ns) != 1 || ns[0]["name"] != "Unknown" {
		t.Fatalf("B2-BUG-30 explicit Unknown name was replaced: %#v", ns)
	}
	if ns := ParseBracketKVProxies([]byte("[Tag] = http, example.com, 80")); len(ns) != 1 || ns[0]["name"] != "example.com" {
		t.Fatalf("B2-BUG-30 missing name fallback changed: %#v", ns)
	}
	if ns := ParseBracketKVProxies([]byte(`A = vless, a.example, 443, alpn="h2",http/1.1`)); len(ns) != 1 {
		t.Fatalf("B2-BUG-35 failed: %#v", ns)
	} else {
		alpn, _ := ns[0]["alpn"].([]string)
		if len(alpn) != 2 || alpn[0] != "h2" || alpn[1] != "http/1.1" {
			t.Fatalf("B2-BUG-35 alpn=%#v", alpn)
		}
	}

	// B2-BUG-21
	arr21 := []byte(`[{"server":"a.example","server_port":443,"method":"aes-128-gcm","password":"p","plugin":"v2ray-plugin","plugin_opts":"tls=maybe"}]`)
	obj21 := []byte(`{"version":1,"servers":[{"server":"a.example","server_port":443,"method":"aes-128-gcm","password":"p","plugin":"v2ray-plugin","plugin_opts":"tls=maybe"}]}`)
	ea, _ := ParseContentOrderPreserving(arr21, "a", false, nil)
	eo, _ := ParseContentOrderPreserving(obj21, "o", false, nil)
	if len(ea) != 1 || len(eo) != 1 || ea[0].ParseError == "" || ea[0].ParseError != eo[0].ParseError {
		t.Fatalf("B2-BUG-21 mismatch: arr=%+v obj=%+v", ea, eo)
	}

	// B2-BUG-22
	if NormalizeNode(map[string]any{"name": "n", "type": "http", "server": []any{"example.com"}, "port": 80}) {
		t.Fatal("B2-BUG-22: slice server accepted")
	}
	if NormalizeNode(map[string]any{"name": "n", "type": []any{"http"}, "server": "example.com", "port": 80}) {
		t.Fatal("B2-BUG-22: slice type accepted")
	}

	// B2-BUG-23
	n23 := convertXrayOutbound(map[string]any{
		"protocol": "trojan", "tag": "t1",
		"settings": map[string]any{"servers": []any{map[string]any{"address": "a.example", "port": 443, "password": " secret "}}},
	})
	if n23 == nil || n23["password"] != " secret " {
		t.Fatalf("B2-BUG-23 password trimmed: %#v", n23)
	}

	// B2-BUG-24 + B2-CON-07
	if es, _ := ParseContentOrderPreserving([]byte(`{"vless":["vless://","http://u:p@a.example:80#A"]}`), "s", false, nil); len(es) != 2 || es[0].ParseError == "" || es[1].ParseError != "" {
		t.Fatalf("B2-BUG-24 failed: %+v", es)
	}
	if es, _ := ParseContentOrderPreserving([]byte(`{"http":["[2001:db8::1]:443"]}`), "s", false, nil); len(es) != 1 || es[0].ParseError != "" || es[0].RawConfig["server"] != "2001:db8::1" {
		t.Fatalf("B2-CON-07 failed: %+v", es)
	}

	// B2-BUG-25
	if NormalizeNode(map[string]any{"name": "m", "type": "mieru", "server": "a.example", "port": 443, "port-range": "9000-8000"}) {
		t.Fatal("B2-BUG-25: invalid port-range accepted alongside port")
	}

	// B2-BUG-26
	m26 := map[string]any{
		"name": "n", "type": "vless", "server": "a.example", "port": 443, "network": "httpupgrade",
		"ws-opts":          map[string]any{"headers": map[string]any{"User-Agent": "ua"}},
		"httpupgrade-opts": map[string]any{"host": "h.example"},
	}
	if !NormalizeNode(m26) {
		t.Fatal("B2-BUG-26 NormalizeNode failed")
	}
	hdrs26 := m26["ws-opts"].(map[string]any)["headers"].(map[string]any)
	if hdrs26["Host"] != "h.example" || hdrs26["User-Agent"] != "ua" {
		t.Fatalf("B2-BUG-26 headers lost Host: %#v", hdrs26)
	}

	// B2-BUG-28
	if h, p := SplitHostPortLoose("2001:db8::1"); h != "2001:db8::1" || p != "" {
		t.Fatalf("B2-BUG-28 got host=%q port=%q", h, p)
	}

	// B2-BUG-29
	if be, ok := brokenBracketProxyEntry(`vmess=example.com:bad, tag="A,B"`, "server_local", "s"); !ok || be.Name != "A,B" {
		t.Fatalf("B2-BUG-29 ok=%v entry=%+v", ok, be)
	}

	// B2-BUG-32
	names32 := map[string]int{}
	ms32 := parseMieruForTest("mierus://u:p@a.example:443?port=99999&port=8443#M", names32)
	if len(ms32) != 1 || names32["M-99999"] != 0 {
		t.Fatalf("B2-BUG-32 invalid port consumed name suffix: ms=%#v names=%v", ms32, names32)
	}
	if _, leaked := names32["M-99999"]; leaked {
		t.Fatalf("B2-BUG-32 invalid port registered in names map: %v", names32)
	}
	names32b := map[string]int{}
	ms32b := parseMieruForTest("mierus://u:p@a.example:443?port=99999&port=8443&port=8443#M", names32b)
	if len(ms32b) != 2 || ms32b[0]["name"] != "M-8443" || ms32b[1]["name"] != "M-8443-01" {
		t.Fatalf("B2-BUG-32 unexpected names: %#v", ms32b)
	}

	// B2-BUG-33
	if got := ToIntPort(math.Exp2(63)); got != 0 {
		t.Fatalf("B2-BUG-33 ToIntPort(2^63) = %d, want 0", got)
	}

	// B2-CON-02
	wgSplit := map[string]any{
		"name": "wg", "type": "wireguard", "private-key": "k",
		"peers": []any{
			map[string]any{"public-key": "pk"},
			map[string]any{"server": "a.example", "port": 51820},
		},
	}
	if NormalizeNode(wgSplit) {
		t.Fatal("B2-CON-02: split incomplete WireGuard peers accepted")
	}

	// B2-CON-03
	wgXR := convertXrayOutbound(map[string]any{
		"protocol": "wireguard", "tag": "wg",
		"settings": map[string]any{
			"secretKey": "k",
			"address":   []any{"2001:db8::1/128", "10.0.0.2/32"},
			"peers":     []any{map[string]any{"endpoint": "a.example:51820", "publicKey": "pk"}},
		},
	})
	if wgXR == nil || wgXR["ip"] != "10.0.0.2/32" || wgXR["ipv6"] != "2001:db8::1/128" {
		t.Fatalf("B2-CON-03 failed: %#v", wgXR)
	}

	// B2-CON-04
	wgSB := ConvertSingBoxOutbounds([]any{map[string]any{
		"type": "wireguard", "tag": "wg", "private_key": "k",
		"peers": []any{map[string]any{"address": "a.example", "port": 51820, "public_key": "pk", "allowed_ips": []any{"0.0.0.0/0"}}},
	}})
	if len(wgSB) != 1 || wgSB[0]["peers"] == nil {
		t.Fatalf("B2-CON-04 single peer lost peers slice: %#v", wgSB)
	}

	// B2-CON-05 + B2-CON-06
	if !needsMihomoLinkPatchStr("vless://u@a.example:443?type=XHTTP#N") {
		t.Fatal("B2-CON-05 case-insensitive check failed")
	}
	nodeECH := map[string]any{"type": "vless", "server": "a.example", "port": 443, "uuid": "u"}
	patchMihomoNodesFromLinks([]map[string]any{nodeECH}, []string{"vless://u@a.example:0443?ech=ab+cd#N"})
	if eo, _ := nodeECH["ech-opts"].(map[string]any); eo["config"] != "ab+cd" {
		t.Fatalf("B2-CON-05/06 failed: %#v", nodeECH["ech-opts"])
	}

	// B2-CON-11
	wg11 := map[string]any{
		"name": "wg", "type": "wireguard", "server": "bad.example", "port": 65536, "private-key": "k",
		"peers": []any{map[string]any{"server": "ok.example", "port": 51820, "public-key": "pk"}},
	}
	if !NormalizeNode(wg11) {
		t.Fatal("B2-CON-11 NormalizeNode rejected valid fallback peer")
	}
	if e := mapToEntry(wg11, "", "s"); e.Server != "ok.example:51820" {
		t.Fatalf("B2-CON-11 got server=%q, want ok.example:51820", e.Server)
	}

	// B2-CON-12
	es12, _ := ParseContentOrderPreserving([]byte("[server_local]\nvmess=example.com:443, method=aes-128-gcm, password=uuid-here, tag=v1\n"), "s", false, nil)
	if len(es12) != 1 || es12[0].RawConfig["uuid"] != "uuid-here" || es12[0].RawConfig["password"] != nil {
		t.Fatalf("B2-CON-12 failed: %+v", es12)
	}

	// B2-CON-22
	if es, _ := ParseContentOrderPreserving([]byte(`{"mierus":["mierus://u:p@a.example:443#M"]}`), "s", false, nil); len(es) != 1 || es[0].ParseError != "" {
		t.Fatalf("B2-CON-22 mierus dict failed: %+v", es)
	}
	for _, source := range []string{"socks.txt", "all.txt", "http2.txt"} {
		entries, err := ParseContentOrderPreserving([]byte("127.0.0.1:1080"), source, false, nil)
		if err != nil || len(entries) != 1 || entries[0].Source != source || entries[0].Type != "unknown" || entries[0].ParseError != "缺少代理协议" {
			t.Fatalf("B2-CON-22 filename %q must not infer a protocol: %+v, %v", source, entries, err)
		}
	}

	// B2-PERF-01: linear splitHeaderParts
	parts := splitHeaderParts("Host:example.com; User-Agent:Mozilla/5.0 (X11; Linux x86_64); X-Test:a;b")
	if len(parts) != 3 || parts[0] != "Host:example.com" || parts[1] != "User-Agent:Mozilla/5.0 (X11; Linux x86_64)" || parts[2] != "X-Test:a;b" {
		t.Fatalf("B2-PERF-01 correctness failed: %#v", parts)
	}
	// Ensure 8000 semicolons with trailing colon runs cleanly in linear time.
	_ = splitHeaderParts(strings.Repeat("a;", 8000) + "z:1")

	// B2-PERF-07: single-pass normalizeLineEndings
	if got := string(normalizeLineEndings([]byte("a\r\nb\rc\nd"))); got != "a\nb\nc\nd" {
		t.Fatalf("normalizeLineEndings got %q", got)
	}
}

func parseMieruForTest(raw string, names map[string]int) []map[string]any {
	u, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		panic(fmt.Sprintf("bad test url: %v", err))
	}
	return buildMieruNodes(u.URL, names)
}
