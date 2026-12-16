package proxyclient

import (
	"testing"

	"github.com/antryx/nodechecker/internal/parser"
	"github.com/metacubex/mihomo/adapter"
)

func TestConvertedSpecialFormatsParseInMihomo(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "mieru with port and port_range",
			raw:  `{"outbounds":[{"type":"mieru","tag":"m1","server":"example.com","server_port":8443,"port_range":"8444-8450","username":"u","password":"p","transport":"TCP"}]}`,
		},
		{
			name: "sing-box wireguard multi-peers",
			raw:  `{"endpoints":[{"type":"wireguard","tag":"wg-sb","private_key":"cHJpdjAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc=","address":["172.16.0.2/32"],"peers":[{"address":"a.example.com","port":51820,"public_key":"cHViQTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg=","allowed_ips":["0.0.0.0/0"]},{"address":"b.example.com","port":51821,"public_key":"cHViQjEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg=","allowed_ips":["::/0"]}]}]}`,
		},
		{
			name: "xray wireguard multi-peers",
			raw:  `{"outbounds":[{"protocol":"wireguard","tag":"wg-xr","settings":{"secretKey":"cHJpdjAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc=","address":["172.16.0.2/32"],"peers":[{"endpoint":"a.example.com:51820","publicKey":"cHViQTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg=","allowedIPs":["0.0.0.0/0"]},{"endpoint":"b.example.com:51821","publicKey":"cHViQjEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg=","allowedIPs":["::/0"]}]}}]}`,
		},
		{
			name: "surge ws-headers with URL and semicolon User-Agent",
			raw:  `node = trojan, example.com, 443, password=p, ws=true, ws-headers="Origin:https://example.com|User-Agent:Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"`,
		},
		{
			name: "single-line sing-box vless JSON",
			raw:  `{"type":"vless","tag":"sb1","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := parser.ParseContentOrderPreserving([]byte(tc.raw), "test", false, nil)
			if err != nil || len(entries) != 1 || entries[0].ParseError != "" {
				t.Fatalf("ParseContentOrderPreserving failed: entries=%+v err=%v", entries, err)
			}
			px, err := adapter.ParseProxy(entries[0].RawConfig)
			if err != nil {
				t.Fatalf("Mihomo adapter.ParseProxy rejected %#v: %v", entries[0].RawConfig, err)
			}
			_ = px.Close()
		})
	}
}
