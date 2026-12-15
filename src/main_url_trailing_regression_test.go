package main

import (
	"reflect"
	"testing"
)

func TestCLIURLTrailingCommaPreserved(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"https://example.com/sub?token=value,", []string{"https://example.com/sub?token=value,"}},
		{"https://example.com/path,", []string{"https://example.com/path,"}},
		{"https://a.example/sub,https://b.example/sub?token=value,", []string{"https://a.example/sub", "https://b.example/sub?token=value,"}},
	} {
		if got := splitURLValues(tc.input); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitURLValues(%q) = %#v, want %#v", tc.input, got, tc.want)
		}
	}
}
