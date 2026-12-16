package preflight

import "testing"

func TestP2ServerHostPortRejectsOutOfRangeAndLocalhost(t *testing.T) {
	bad := []map[string]any{
		{"server": "localhost", "port": 443},
		{"server": "sub.localhost", "port": 8080},
		{"server": "LOCALHOST:443"},
		{"server": "example.com", "port": 0},
		{"server": "example.com", "port": -1},
		{"server": "example.com", "port": 65536},
		{"server": "example.com", "port": 99999},
		{"server": "example.com:99999"},
		{"server": "127.0.0.1", "port": 443},
	}
	for _, raw := range bad {
		if h, p, ok := serverHostPort(raw); ok {
			t.Fatalf("expected %v rejected, got host=%q port=%q", raw, h, p)
		}
	}

	good := []struct {
		raw  map[string]any
		host string
		port string
	}{
		{map[string]any{"server": "example.com", "port": 443}, "example.com", "443"},
		{map[string]any{"server": "example.com:65535"}, "example.com", "65535"},
	}
	for _, tc := range good {
		h, p, ok := serverHostPort(tc.raw)
		if !ok || h != tc.host || p != tc.port {
			t.Fatalf("serverHostPort(%v) = (%q, %q, %v), want (%q, %q, true)", tc.raw, h, p, ok, tc.host, tc.port)
		}
	}
}
