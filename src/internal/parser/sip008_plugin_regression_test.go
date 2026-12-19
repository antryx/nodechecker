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
	if !ok {
		t.Fatalf("missing plugin options: %+v", entries[0].RawConfig)
	}
	tlsEnabled, isBool := opts["tls"].(bool)
	if !isBool || tlsEnabled {
		t.Fatalf("explicit tls=false must be a boolean false: %+v", opts)
	}
}

func TestSingBoxShadowsocksPluginUsesSIP008Semantics(t *testing.T) {
	for _, tc := range []struct {
		name      string
		plugin    string
		opts      any
		wantError bool
	}{
		{name: "string options", plugin: "v2ray-plugin", opts: "tls=false;host=example.com"},
		{name: "object options", plugin: "v2ray-plugin", opts: map[string]any{"tls": false, "host": "example.com"}},
		{name: "unknown plugin", plugin: "unsupported-plugin", opts: "foo=bar", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes := ConvertSingBoxOutbounds([]any{map[string]any{
				"type": "shadowsocks", "tag": "sb", "server": "example.com", "server_port": 443,
				"method": "aes-128-gcm", "password": "pass", "plugin": tc.plugin, "plugin_opts": tc.opts,
			}})
			entries := mapsToEntries(nodes, "singbox")
			if len(entries) != 1 {
				t.Fatalf("entries=%+v", entries)
			}
			if tc.wantError {
				if entries[0].ParseError == "" {
					t.Fatalf("unknown plugin was accepted: %+v", entries[0])
				}
				return
			}
			if entries[0].ParseError != "" {
				t.Fatalf("valid plugin rejected: %+v", entries[0])
			}
			opts, ok := entries[0].RawConfig["plugin-opts"].(map[string]any)
			if !ok {
				t.Fatalf("missing parsed plugin options: %+v", entries[0].RawConfig)
			}
			tlsEnabled, isBool := opts["tls"].(bool)
			if !isBool || tlsEnabled || opts["host"] != "example.com" {
				t.Fatalf("plugin options not preserved: %+v", opts)
			}
		})
	}
}

func TestGeneralSIP008PluginObjectMatchesString(t *testing.T) {
	for _, tc := range []struct {
		name      string
		opts      any
		wantError bool
	}{
		{name: "string", opts: "tls=false;host=example.com"},
		{name: "object", opts: map[string]any{"tls": false, "host": "example.com"}},
		{name: "unknown", opts: "foo=bar", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plugin := "v2ray-plugin"
			if tc.wantError {
				plugin = "unsupported-plugin"
			}
			nodes := ConvertGeneralJSONArray([]any{map[string]any{
				"server": "example.com", "server_port": 443, "method": "aes-128-gcm", "password": "pass",
				"plugin": plugin, "plugin_opts": tc.opts,
			}})
			entries := mapsToEntries(nodes, "general-sip008")
			if len(entries) != 1 {
				t.Fatalf("entries=%+v", entries)
			}
			if tc.wantError {
				if entries[0].ParseError == "" {
					t.Fatalf("unknown plugin was accepted: %+v", entries[0])
				}
				return
			}
			if entries[0].ParseError != "" {
				t.Fatalf("valid plugin rejected: %+v", entries[0])
			}
			opts, ok := entries[0].RawConfig["plugin-opts"].(map[string]any)
			if !ok {
				t.Fatalf("missing plugin options: %+v", entries[0].RawConfig)
			}
			tlsEnabled, isBool := opts["tls"].(bool)
			if !isBool || tlsEnabled || opts["host"] != "example.com" {
				t.Fatalf("plugin options not preserved: %+v", opts)
			}
		})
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
