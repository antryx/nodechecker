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
		{"tiktok rehydration", Result{Status: StatusUnlocked, Region: "AT", RegionSource: "tiktok_app_context"}, "√ AT"},
		{"tiktok lowercase normalized", Result{Status: StatusUnlocked, Region: "nl", RegionSource: "tiktok_sigi_context"}, "√ NL"},
		{"chatgpt compliance", Result{Status: StatusUnlocked, Region: "US", RegionSource: "openai_compliance"}, "√ US"},
		{"chatgpt trace fallback", Result{Status: StatusUnlocked, Region: "DE", RegionSource: "chatgpt_trace"}, "√ DE"},
		{"chatgpt noted", Result{Status: StatusUnlocked, Region: "JP", RegionSource: "openai_compliance", Note: "地区支持"}, "√(地区支持) JP"},
		{"chatgpt unverified noted", Result{Status: StatusUnlocked, Region: "GB", RegionSource: "openai_compliance", Note: "风控未验证"}, "√(风控未验证) GB"},
		{"gemini iso3 exact", Result{Status: StatusUnlocked, Region: "USA", RegionSource: "gemini_page"}, "√ US"},
		{"gemini hkg", Result{Status: StatusUnlocked, Region: "HKG", RegionSource: "gemini_page"}, "√ HK"},
		{"netflix request country", Result{Status: StatusUnlocked, Region: "DE", RegionSource: "netflix_request_country"}, "√ DE"},
		{"netflix originals noted", Result{Status: StatusUnlocked, Region: "IT", RegionSource: "netflix_originating_url", Note: "仅自制"}, "√(仅自制) IT"},
		{"netflix no region", Result{Status: StatusUnlocked, Note: "仅自制"}, "√(仅自制)"},
		{"youtube premium primary", Result{Status: StatusUnlocked, Region: "TW", RegionSource: "youtube_premium"}, "√ TW"},
		{"youtube premium plus sw", Result{Status: StatusUnlocked, Region: "DE", RegionSource: "youtube_premium+sw"}, "√ DE"},
		{"youtube no premium noted", Result{Status: StatusUnlocked, Region: "RU", RegionSource: "youtube_premium+sw", Note: "无会员"}, "√(无会员) RU"},
		{"youtube unverified via gpol", Result{Status: StatusUnlocked, Region: "tr", RegionSource: "youtube_premium+gpol", Note: "会员未核实"}, "√(会员未核实) TR"},
		{"youtube secondary plus sw", Result{Status: StatusUnlocked, Region: "JP", RegionSource: "youtube_premium_secondary+sw"}, "√ JP"},
		{"youtube sw plus gpol", Result{Status: StatusUnlocked, Region: "NL", RegionSource: "youtube_sw+gpol"}, "√ NL"},
		{"youtube premium sw gpol", Result{Status: StatusUnlocked, Region: "FI", RegionSource: "youtube_premium+sw+gpol"}, "√ FI"},
		{"spotify signup api", Result{Status: StatusUnlocked, Region: "US", RegionSource: "spotify_signup_api"}, "√ US"},
		{"spotify signup api all sources", Result{Status: StatusUnlocked, Region: "tr", RegionSource: "spotify_signup_api+accounts+web"}, "√ TR"},
		{"spotify web anomaly noted", Result{Status: StatusUnlocked, Region: "IT", RegionSource: "spotify_signup_api+accounts", Note: "网页异常"}, "√(网页异常) IT"},
		{"spotify signup unverified noted", Result{Status: StatusUnlocked, Region: "CA", RegionSource: "spotify_web_market+accounts", Note: "注册未核实"}, "√(注册未核实) CA"},
		{"spotify accounts plus api", Result{Status: StatusUnlocked, Region: "JP", RegionSource: "spotify_accounts+api"}, "√ JP"},
		{"spotify web plus api", Result{Status: StatusUnlocked, Region: "AU", RegionSource: "spotify_web_market+api"}, "√ AU"},
		{"spotify web dual signal", Result{Status: StatusUnlocked, Region: "SE", RegionSource: "spotify_web_market", Note: "注册未核实"}, "√(注册未核实) SE"},
		{"spotify rejects UK", Result{Status: StatusUnlocked, Region: "UK", RegionSource: "spotify_signup_api"}, "√"},
		{"spotify rejects INT", Result{Status: StatusUnlocked, Region: "INT", RegionSource: "spotify_web_market"}, "√"},
		{"spotify unknown source", Result{Status: StatusUnlocked, Region: "US", RegionSource: "spotify_landing"}, "√"},
		{"spotify locked never shows region", Result{Status: StatusLocked, Region: "RU", Reason: "region_blocked"}, "×"},
		{"spotify suspect never shows region", Result{Status: StatusError, Region: "CN", Reason: "suspect_region"}, "-"},
		{"youtube cn redirect locked never shows region", Result{Status: StatusLocked, Region: "CN", RegionSource: "youtube_google_cn_redirect+sw"}, "×"},
		{"youtube unknown composite source rejected", Result{Status: StatusUnlocked, Region: "US", RegionSource: "youtube_premium+landing"}, "√"},
		{"youtube rejects UK alias", Result{Status: StatusUnlocked, Region: "UK", RegionSource: "youtube_premium"}, "√"},
		{"youtube error never shows region", Result{Status: StatusError, Region: "CN", Reason: "suspect_region"}, "-"},
		{"no source stays symbol", Result{Status: StatusUnlocked, Region: "US"}, "√"},
		{"claude api landing country not viewer evidence", Result{Status: StatusUnlocked, Region: "IT", RegionSource: "anthropic_api", Note: "风控未验证"}, "√(风控未验证)"},
		{"bilibili catalog region not country", Result{Status: StatusUnlocked, Region: "HK/MO/TW"}, "√"},
		{"bilibili tw without source", Result{Status: StatusUnlocked, Region: "TW"}, "√"},
		{"bilibili pgc+zone hk", Result{Status: StatusUnlocked, Region: "hk", RegionSource: "bilibili_pgc+zone"}, "√ HK"},
		{"bilibili pgc+zone mo vip noted", Result{Status: StatusUnlocked, Region: "MO", RegionSource: "bilibili_pgc+zone", Note: "会员未验证"}, "√(会员未验证) MO"},
		{"bilibili pgc+zone tw", Result{Status: StatusUnlocked, Region: "TW", RegionSource: "bilibili_pgc+zone"}, "√ TW"},
		{"bilibili pgc+zone rejects out-of-catalog cc", Result{Status: StatusUnlocked, Region: "US", RegionSource: "bilibili_pgc+zone"}, "√"},
		{"bilibili pgc+zone rejects composite tag", Result{Status: StatusUnlocked, Region: "HK/MO/TW", RegionSource: "bilibili_pgc+zone"}, "√"},
		{"bilibili pgc+zone locked hides cc", Result{Status: StatusLocked, Region: "TW", RegionSource: "bilibili_pgc+zone"}, "×"},
		{"bilibili pgc+zone error hides cc", Result{Status: StatusError, Region: "HK", RegionSource: "bilibili_pgc+zone", Reason: "entitlement_unverified"}, "-"},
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
		{"tiktok rejects UK alias", Result{Status: StatusUnlocked, Region: "UK", RegionSource: "tiktok_app_context"}, "√"},
		{"tiktok rejects XX", Result{Status: StatusUnlocked, Region: "XX", RegionSource: "tiktok_app_context"}, "√"},
		{"tiktok rejects AN", Result{Status: StatusUnlocked, Region: "AN", RegionSource: "tiktok_app_context"}, "√"},
		{"tiktok rejects LAX", Result{Status: StatusUnlocked, Region: "LAX", RegionSource: "tiktok_app_context"}, "√"},
		{"tiktok rejects pop code", Result{Status: StatusUnlocked, Region: "US-EastRed", RegionSource: "tiktok_app_context"}, "√"},
		{"locked never shows region", Result{Status: StatusLocked, Region: "HK", RegionSource: "tiktok_app_context"}, "×"},
		{"error never shows region", Result{Status: StatusError, Region: "CN", RegionSource: "tiktok_app_context", Reason: "suspect_region"}, "-"},
		{"raw value untouched", Result{Status: StatusUnlocked, Region: "US", RegionSource: "tiktok_app_context", RawValue: "原生 IP"}, "原生 IP"},
		{"custom symbols", Result{Status: StatusUnlocked, Region: "TW", RegionSource: "tiktok_app_context"}, "√ TW"},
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
	if got := (Result{Status: StatusUnlocked, Region: "US", RegionSource: "tiktok_app_context"}).FormatCellWithRegion("✓", "✗", true); got != "✓ US" {
		t.Errorf("custom unlocked symbol got %q", got)
	}
	if got := (Result{Status: StatusLocked, Region: "CN", RegionSource: "tiktok_app_context"}).FormatCellWithRegion("✓", "✗", true); got != "✗" {
		t.Errorf("custom locked symbol got %q", got)
	}
}
