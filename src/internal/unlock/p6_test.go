package unlock

import "testing"

func TestP6IPProfileCacheKeyNormalized(t *testing.T) {
	cases := [][4]string{
		{"2001:0db8::1", " us ", "2001:db8::1", "US"},
		{"::ffff:192.0.2.1", "jp", "192.0.2.1", "JP"},
		{" 198.51.100.5 ", " Sg ", "198.51.100.5", "SG"},
	}
	for _, tc := range cases {
		a := ipProfileCacheKey(tc[0], tc[1])
		b := ipProfileCacheKey(tc[2], tc[3])
		if a != b {
			t.Errorf("ipProfileCacheKey(%q,%q)=%q != ipProfileCacheKey(%q,%q)=%q", tc[0], tc[1], a, tc[2], tc[3], b)
		}
	}

	if got := ipProfileCacheKey("::ffff:192.0.2.1", " jp "); got != "192.0.2.1|JP" {
		t.Fatalf("unexpected normalized cache key %q", got)
	}
	if ipProfileCacheKey("192.0.2.1", "US") == ipProfileCacheKey("192.0.2.1", "JP") {
		t.Fatal("different landing countries must not share an IP profile")
	}
	if ipProfileCacheKey("192.0.2.1", "US") == ipProfileCacheKey("192.0.2.2", "US") {
		t.Fatal("different IP addresses must not share an IP profile")
	}
}
