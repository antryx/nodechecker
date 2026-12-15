package parser

import "testing"

func TestBracketBareApostropheDoesNotSwallowFields(t *testing.T) {
	line := `node = ss, example.com, 443, encrypt-method=aes-128-gcm, password=can't, udp=true`
	nodes := ParseBracketKVProxies([]byte(line))
	if len(nodes) != 1 {
		t.Fatalf("nodes: %#v", nodes)
	}
	if nodes[0]["password"] != "can't" || nodes[0]["udp"] != true {
		t.Fatalf("bare apostrophe corrupted fields: %#v", nodes[0])
	}
}
