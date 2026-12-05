package main

import (
	"reflect"
	"testing"
)

func TestSlugify(t *testing.T) {
	cases := map[string]string{
		"v2rayfree":             "v2rayfree",
		"https://example.com/a": "https-example-com-a",
		"":                      "source",
		"  a b  ":               "a-b",
	}
	for in, want := range cases {
		if got := slugify(in); got != want {
			t.Errorf("slugify(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDedupeNames(t *testing.T) {
	in := []string{"US", "US", "JP", "US"}
	want := []string{"US", "US#2", "JP", "US#3"}
	if got := dedupeNames(in); !reflect.DeepEqual(got, want) {
		t.Errorf("dedupeNames = %v, want %v", got, want)
	}
	if got := dedupeNames(nil); len(got) != 0 {
		t.Errorf("dedupeNames(nil) = %v, want empty", got)
	}
}

func TestClashConfigShape(t *testing.T) {
	cfg := clashConfig([]map[string]any{{"name": "N1", "type": "ss"}}, []string{"N1"})
	if cfg["mixed-port"] != 7890 {
		t.Fatalf("mixed-port = %v", cfg["mixed-port"])
	}
	groups := cfg["proxy-groups"].([]map[string]any)
	if len(groups) != 1 || groups[0]["name"] != "PROXY" {
		t.Fatalf("groups = %v", groups)
	}
}
