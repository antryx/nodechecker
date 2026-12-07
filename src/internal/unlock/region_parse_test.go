package unlock

import "testing"

// parseNetflixRegionURL 不得凭空编造地区：解析不到就返回空，由调用方输出「√」不带地区。
func TestParseNetflixRegionURLNoFabrication(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://www.netflix.com/de-en/title/70143836", "DE"},
		{"https://www.netflix.com/it-en/title/70143836", "IT"},
		{"https://www.netflix.com/ee/title/70143836", "EE"},
		{"https://www.netflix.com/title/70143836", ""},
		{"https://www.netflix.com/browse", ""},
		{"https://www.netflix.com/en/title/70143836", ""},
		{"https://www.netflix.com/ja/title/70143836", ""},
		{"https://www.netflix.com/zh/title/70143836", ""},
		{"https://www.netflix.com/uk/title/70143836", ""},
		{"https://www.netflix.com/eu/title/70143836", ""},
		{"https://www.netflix.com/xx/title/70143836", ""},
		{"https://www.netflix.com/de-en/title/70143836/seasons", ""},
		{"https://example.com/de-en/title/70143836", ""},
		{"https://www.netflix.com:8443/de-en/title/70143836", ""},
		{"http://www.netflix.com:8080/de-en/title/70143836", ""},
		{"/tw-en/title/80018499", "TW"},
		{"", ""},
	}
	for _, c := range cases {
		if got := parseNetflixRegionURL(c.in); got != c.want {
			t.Errorf("parseNetflixRegionURL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// 解锁列只输出对/错符号，不带地区；备注保留在括号里。
func TestFormatCellSymbolOnly(t *testing.T) {
	cases := []struct{ region, want string }{
		{"US", "√"},
		{"GB", "√"},
		{"", "√"},
		{"LAX", "√"},
	}
	for _, c := range cases {
		r := Result{Status: StatusUnlocked, Region: c.region}
		if got := r.FormatCell("√", "×"); got != c.want {
			t.Errorf("FormatCell(region=%q) = %q, want %q", c.region, got, c.want)
		}
	}
	if got := (Result{Status: StatusLocked}).FormatCell("√", "×"); got != "×" {
		t.Errorf("锁定时应为 ×，got %q", got)
	}
	if got := (Result{Status: StatusUnlocked, Region: "SG", Note: "自制"}).FormatCell("√", "×"); got != "√(自制)" {
		t.Errorf("备注格式错误: %q", got)
	}
	if got := (Result{Status: StatusUnlocked, RawValue: "原生 IP"}).FormatCell("√", "×"); got != "原生 IP" {
		t.Errorf("RawValue 应原样输出: %q", got)
	}
}
