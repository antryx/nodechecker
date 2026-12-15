package parser

import "testing"

func TestBracketQuotedPositionalPasswordContainingEquals(t *testing.T) {
	nodes := ParseBracketKVProxies([]byte(`node = ss, example.com, 443, aes-128-gcm, "a=b,c", udp=true`))
	if len(nodes) != 1 || nodes[0]["password"] != "a=b,c" || nodes[0]["udp"] != true {
		t.Fatalf("quoted positional password must be preserved: %#v", nodes)
	}
}
