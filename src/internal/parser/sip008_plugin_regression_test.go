package parser

import (
	"encoding/base64"
	"testing"
)

func TestSIP008UnknownPluginDoesNotSilentlyConnectWithoutPlugin(t *testing.T) {
	data := []byte(`{"version":1,"servers":[{"server":"example.com","server_port":443,"method":"aes-128-gcm","password":"pass","plugin":"unsupported-plugin","plugin_opts":"foo=bar"}]}`)
	entries, err := ParseContentOrderPreserving(data, "sip008.json", false, nil)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	e := entries[0]
	if e.ParseError == "" && e.RawConfig["plugin"] != "unsupported-plugin" {
		t.Fatalf("unsupported plugin discarded; node may connect with different semantics: %+v", e)
	}
}

func TestSSDUnknownPluginPreservesFailedRow(t *testing.T) {
	payload := `{"airport":"demo","port":443,"encryption":"aes-128-gcm","password":"pass","plugin":"unknown-obfs-plugin","servers":[{"server":"example.com","remarks":"one"}]}`
	link := "ssd://" + base64.RawStdEncoding.EncodeToString([]byte(payload))
	entries, err := ParseContentOrderPreserving([]byte(link), "ssd", false, nil)
	if err != nil || len(entries) != 1 || entries[0].ParseError == "" || entries[0].Name != "one" {
		t.Fatalf("unknown plugin must be explicit failed row: entries=%+v err=%v", entries, err)
	}
}

func TestSIP008SupportedPluginsRetainSettings(t *testing.T) {
	cases := []struct {
		plugin   string
		wantName string
		wantOpts map[string]any
	}{
		{"obfs", "obfs", map[string]any{"mode": "http", "host": "a.example"}},
		{"obfs-local", "obfs", map[string]any{"mode": "http", "host": "a.example"}},
		{"simple-obfs", "obfs", map[string]any{"mode": "http", "host": "a.example"}},
		{"v2ray-plugin", "v2ray-plugin", map[string]any{"mode": "websocket", "host": "b.example", "tls": true, "path": "/ws"}},
	}
	for _, tc := range cases {
		node := map[string]any{}
		if !applySIP008Plugin(node, tc.plugin, "obfs=http;obfs-host=a.example;host=b.example;tls;path=/ws") {
			t.Fatalf("supported plugin %q not recognized: %+v", tc.plugin, node)
		}
		if got := node["plugin"]; got != tc.wantName {
			t.Fatalf("plugin %q mapped to %#v, want %q", tc.plugin, got, tc.wantName)
		}
		opts, ok := node["plugin-opts"].(map[string]any)
		if !ok {
			t.Fatalf("plugin %q missing plugin-opts: %+v", tc.plugin, node)
		}
		for k, want := range tc.wantOpts {
			if opts[k] != want {
				t.Fatalf("plugin %q opts[%q] = %#v, want %#v", tc.plugin, k, opts[k], want)
			}
		}
	}
}

func TestSIP008V2RayPluginExplicitTLSFalse(t *testing.T) {
	data := []byte(`{"version":1,"servers":[{"server":"example.com","server_port":443,"method":"aes-128-gcm","password":"pass","plugin":"v2ray-plugin","plugin_opts":"tls=false;host=example.com"}]}`)
	entries, err := ParseContentOrderPreserving(data, "sip008.json", false, nil)
	if err != nil || len(entries) != 1 || entries[0].ParseError != "" {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	opts, ok := entries[0].RawConfig["plugin-opts"].(map[string]any)
	if !ok || opts["tls"] == true {
		t.Fatalf("explicit tls=false became enabled: %+v", entries[0].RawConfig)
	}
}

func TestSIP008V2RayPluginTLSOptions(t *testing.T) {
	for _, tc := range []struct {
		option string
		valid  bool
		value  bool
	}{
		{"tls", true, true}, {"tls=true", true, true}, {"tls=false", true, false},
		{"tls=0", true, false}, {"tls=maybe", false, false},
	} {
		node := map[string]any{}
		valid := applySIP008Plugin(node, "v2ray-plugin", tc.option)
		if valid != tc.valid {
			t.Errorf("%s valid=%v want %v", tc.option, valid, tc.valid)
			continue
		}
		if valid && node["plugin-opts"].(map[string]any)["tls"] != tc.value {
			t.Errorf("%s options=%v", tc.option, node["plugin-opts"])
		}
	}
}
