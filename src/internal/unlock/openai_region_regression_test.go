package unlock

import "testing"

func TestValidOpenAIRegionRequiresAssignedISOCode(t *testing.T) {
	for _, tc := range []struct {
		code string
		want bool
	}{
		{"US", true}, {"us", true}, {"GB", true}, {"ZZ", false}, {"XX", false}, {"AN", false}, {"U1", false}, {"USA", false},
	} {
		if got := validOpenAIRegion(tc.code); got != tc.want {
			t.Errorf("validOpenAIRegion(%q) = %v, want %v", tc.code, got, tc.want)
		}
	}
}
