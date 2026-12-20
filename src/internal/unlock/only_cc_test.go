package unlock

import "testing"

// onlyCC 只接受唯一确定的地区码：多地并存时由上游按 region_conflict 判不确定，
// 这里必须返回空而不是随便取一个键（否则同一份响应会因 map 遍历顺序得到不同结论）。
func TestOnlyCC(t *testing.T) {
	cases := []struct {
		name string
		in   map[string]bool
		want string
	}{
		{"nil", nil, ""},
		{"空集合", map[string]bool{}, ""},
		{"唯一", map[string]bool{"US": true}, "US"},
		{"两个不同地区", map[string]bool{"US": true, "JP": true}, ""},
		{"三个不同地区", map[string]bool{"US": true, "JP": true, "SG": true}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := onlyCC(tc.in); got != tc.want {
				t.Fatalf("onlyCC(%v) = %q，期望 %q", tc.in, got, tc.want)
			}
		})
	}
}
