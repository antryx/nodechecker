package parser

import "testing"

func TestBracketBareApostropheDoesNotSwallowFields(t *testing.T) {
	for _, tc := range []struct {
		line, password string
	}{
		{`node = ss, example.com, 443, encrypt-method=aes-128-gcm, password=can't, udp=true`, "can't"},
		{`node = ss, example.com, 443, encrypt-method=aes-128-gcm, password=ends', udp=true`, "ends'"},
		{`node = ss, example.com, 443, encrypt-method=aes-128-gcm, password="a,b", udp=true`, "a,b"},
		{`node = ss, example.com, 443, aes-128-gcm, can't, udp=true`, "can't"},
	} {
		nodes := ParseBracketKVProxies([]byte(tc.line))
		if len(nodes) != 1 {
			t.Fatalf("nodes: %#v", nodes)
		}
		if nodes[0]["password"] != tc.password || nodes[0]["udp"] != true {
			t.Errorf("fields corrupted: %#v", nodes[0])
		}
	}
}
