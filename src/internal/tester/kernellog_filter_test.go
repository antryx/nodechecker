package tester

import (
	"reflect"
	"testing"

	"github.com/antryx/nodechecker/internal/parser"
)

func TestCollectNodeDomainHosts(t *testing.T) {
	entries := []parser.NodeEntry{
		{Name: "A", Server: "Free.Fugui.LoL:443"},
		{Name: "B", Server: "153.56.229.45:443"},
		{Name: "C", Server: "[2606:4700:7::]:443"},
		{Name: "D", Server: "proxy.example.com.:8443"},
		{Name: "E", Server: ""},
	}
	got := collectNodeDomainHosts(entries)
	want := map[string]struct{}{
		"free.fugui.lol":    {},
		"proxy.example.com": {},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("collectNodeDomainHosts() = %#v, want %#v", got, want)
	}
}

func TestMakeKernelLogFilter(t *testing.T) {
	known := map[string]struct{}{
		"free.fugui.lol": {},
		"shared.node.io": {},
		"other.node.io":  {},
	}
	entry := parser.NodeEntry{
		Name:   "🇨🇭CH_1|1.3MB/s",
		Server: "shared.node.io:443",
	}
	keep := makeKernelLogFilter(entry, known)

	cases := []struct {
		name string
		line string
		want bool
	}{
		{"other proxy close dropped", "Closing outdated proxy [🇪🇬 埃及 | EGY]", false},
		{"self proxy close kept", "Closing outdated proxy [🇨🇭CH_1|1.3MB/s]", true},
		{"nested bracket other proxy dropped", "Closing outdated proxy [HK [01]]", false},
		{"other node DNS cache hit dropped", "[DNS] cache hit free.fugui.lol --> [1.160.22.110] A, expire at 2026-12-16 06:54:34", false},
		{"other node DNS arrow dropped", "[DNS] free.fugui.lol --> [1.160.22.110] A from udp://1.1.1.1:53", false},
		{"other node DNS resolve dropped", "[DNS] resolve other.node.io. A", false},
		{"other node DNS cache miss dropped", "[DNS] cache miss free.fugui.lol", false},
		{"self node DNS kept", "[DNS] cache hit shared.node.io --> [1.2.3.4] A", true},
		{"self node DNS arrow kept", "[DNS] shared.node.io --> [1.2.3.4] A from udp://1.1.1.1:53", true},
		{"target test domain DNS kept", "[DNS] resolve cp.cloudflare.com A", true},
		{"target test domain DNS arrow kept", "[DNS] cp.cloudflare.com --> [1.0.0.1] A from udp://1.1.1.1:53", true},
		{"REALITY line kept", "REALITY localAddr: 1.2.3.4:5555 is using X25519MLKEM768 for TLS' communication: false", true},
		{"XTLS line kept", "XTLS Vision read padding: command=0, payloadLen=3874, paddingLen=57", true},
		{"arbitrary error kept", "dial tcp 1.2.3.4:443: i/o timeout", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := keep(tc.line); got != tc.want {
				t.Errorf("keep(%q) = %v, want %v", tc.line, got, tc.want)
			}
		})
	}
}
