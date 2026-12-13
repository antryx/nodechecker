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

// CSV 解锁地区只附在「平台自身响应确认访问者国家」的严格 ISO-2/精确 ISO-3 上；
// 锁定、未知、RawValue、落地国回填（如 Claude API）与限定片单区均不冒充访问者地区。
func TestFormatCellWithRegionProvenance(t *testing.T) {
	cases := []struct {
		name string
		res  Result
		want string
	}{
		{"chatgpt compliance", Result{Status: StatusUnlocked, Region: "US", RegionSource: "openai_compliance"}, "√ US"},
		{"chatgpt trace fallback", Result{Status: StatusUnlocked, Region: "DE", RegionSource: "chatgpt_trace"}, "√ DE"},
		{"chatgpt noted", Result{Status: StatusUnlocked, Region: "JP", RegionSource: "openai_compliance", Note: "地区支持"}, "√ JP"},
		{"chatgpt unverified noted", Result{Status: StatusUnlocked, Region: "GB", RegionSource: "openai_compliance", Note: "风控未验证"}, "√ GB"},
		{"gemini iso3 exact", Result{Status: StatusUnlocked, Region: "USA", RegionSource: "gemini_page"}, "√ US"},
		{"gemini hkg", Result{Status: StatusUnlocked, Region: "HKG", RegionSource: "gemini_page"}, "√ HK"},
		{"netflix request country", Result{Status: StatusUnlocked, Region: "DE", RegionSource: "netflix_request_country"}, "√ DE"},
		{"netflix originals noted", Result{Status: StatusUnlocked, Region: "IT", RegionSource: "netflix_originating_url", Note: "仅自制"}, "√ IT"},
		{"netflix no region", Result{Status: StatusUnlocked, Note: "仅自制"}, "√"},
		{"no source stays symbol", Result{Status: StatusUnlocked, Region: "US"}, "√"},
		{"claude api landing country not viewer evidence", Result{Status: StatusUnlocked, Region: "IT", RegionSource: "anthropic_api", Note: "风控未验证"}, "√"},
		{"disney bam session", Result{Status: StatusUnlocked, Region: "it", RegionSource: "disney_bam_session"}, "√ IT"},
		{"disney bam session+pub+web", Result{Status: StatusUnlocked, Region: "DE", RegionSource: "disney_bam_session+pub+web"}, "√ DE"},
		{"disney web anomaly noted", Result{Status: StatusUnlocked, Region: "IT", RegionSource: "disney_bam_session+pub", Note: "网页异常"}, "√(网页异常) IT"},
		{"disney jp no special case", Result{Status: StatusUnlocked, Region: "JP", RegionSource: "disney_bam_session+pub"}, "√ JP"},
		{"disney rejects UK", Result{Status: StatusUnlocked, Region: "UK", RegionSource: "disney_bam_session"}, "√"},
		{"disney rejects XX", Result{Status: StatusUnlocked, Region: "XX", RegionSource: "disney_bam_session+web"}, "√"},
		{"disney rejects AN", Result{Status: StatusUnlocked, Region: "AN", RegionSource: "disney_bam_session"}, "√"},
		{"disney rejects JA", Result{Status: StatusUnlocked, Region: "JA", RegionSource: "disney_bam_session"}, "√"},
		{"disney without source stays symbol", Result{Status: StatusUnlocked, Region: "US"}, "√"},
		{"disney unknown source stays symbol", Result{Status: StatusUnlocked, Region: "US", RegionSource: "disney_landing"}, "√"},
		{"disney locked hides cc", Result{Status: StatusLocked, Region: "RU", RegionSource: "disney_bam_session", Reason: "region_blocked"}, "×"},
		{"disney ip blocked hides cc", Result{Status: StatusLocked, Region: "DE", Reason: "ip_blocked"}, "×"},
		{"disney error hides cc", Result{Status: StatusError, Region: "IT", RegionSource: "disney_bam_session", Reason: "no_region"}, "-"},
		{"locked never shows region", Result{Status: StatusLocked, Region: "HK", RegionSource: "openai_compliance"}, "×"},
		{"error never shows region", Result{Status: StatusError, Region: "CN", RegionSource: "openai_compliance", Reason: "suspect_region"}, "-"},
		{"raw value untouched", Result{Status: StatusUnlocked, Region: "US", RegionSource: "openai_compliance", RawValue: "原生 IP"}, "原生 IP"},
		{"custom symbols", Result{Status: StatusUnlocked, Region: "TW", RegionSource: "openai_compliance"}, "√ TW"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.res.FormatCellWithRegion("√", "×", true); got != tc.want {
				t.Errorf("FormatCellWithRegion(%+v) = %q, want %q", tc.res, got, tc.want)
			}
			// 关闭开关必须与 FormatCell 完全一致。
			if got, want := tc.res.FormatCellWithRegion("√", "×", false), tc.res.FormatCell("√", "×"); got != want {
				t.Errorf("showRegion=false got %q want %q", got, want)
			}
		})
	}
	if got := (Result{Status: StatusUnlocked, Region: "US", RegionSource: "openai_compliance"}).FormatCellWithRegion("✓", "✗", true); got != "✓ US" {
		t.Errorf("custom unlocked symbol got %q", got)
	}
	if got := (Result{Status: StatusLocked, Region: "CN", RegionSource: "openai_compliance"}).FormatCellWithRegion("✓", "✗", true); got != "✗" {
		t.Errorf("custom locked symbol got %q", got)
	}
}
