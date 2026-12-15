package parser

import "testing"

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
