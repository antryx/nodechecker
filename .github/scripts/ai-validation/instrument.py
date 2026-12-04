"""Temporarily instrument the CI build, emitting only fixed response fingerprints."""
from pathlib import Path

p = Path('src/internal/unlock/registry.go')
s = p.read_text()
needle = '''\treturn resp.StatusCode, data, finalURL, nil
}'''
insert = r'''
	// Temporary CI instrumentation: fixed booleans only, no URLs, response bodies or node data.
	if targetURL == "https://gemini.google.com/" || targetURL == "https://claude.ai/login" {
		kind := "claude"
		trusted := resp.Request != nil && resp.Request.URL != nil && strings.EqualFold(resp.Request.URL.Hostname(), "claude.ai")
		host := "other"
		path := "other"
		if resp.Request != nil && resp.Request.URL != nil {
			switch strings.ToLower(resp.Request.URL.Path) {
			case "", "/": path = "root"
			case "/login", "/login/": path = "login"
			case "/new", "/new/": path = "new"
			case "/unavailable", "/unavailable/": path = "unavailable"
			case "/app-unavailable-in-region", "/app-unavailable-in-region/": path = "region_unavailable"
			}
			switch strings.ToLower(resp.Request.URL.Hostname()) {
			case "claude.ai": host = "claude_ai"
			case "www.claude.ai": host = "www_claude_ai"
			case "claude.com": host = "claude_com"
			case "www.claude.com": host = "www_claude_com"
			case "anthropic.com": host = "anthropic_com"
			case "www.anthropic.com": host = "www_anthropic_com"
			case "console.anthropic.com": host = "console_anthropic_com"
			case "accounts.google.com": host = "google_accounts"
			case "gemini.google.com": host = "gemini_google"
			}
		}
		lower := strings.ToLower(string(data))
		challenge := strings.Contains(lower, "cf_chl") || strings.Contains(lower, "just a moment")
		region := "absent"
		ed, xg := "absent", "absent"
		if targetURL == "https://gemini.google.com/" {
			kind = "gemini"
			trusted = resp.Request != nil && resp.Request.URL != nil && strings.EqualFold(resp.Request.URL.Hostname(), "gemini.google.com")
			if m := reGeminiRegion.FindSubmatch(data); len(m) > 1 {
				if geminiBlockedAlpha3[string(m[1])] { region = "static-listed" } else { region = "other" }
			}
			if m := reGeminiEdHLke.FindSubmatch(data); len(m) > 1 { ed = string(m[1]) }
			if m := reGeminiXgpeRd.FindSubmatch(data); len(m) > 1 { xg = string(m[1]) }
		}
		fmt.Fprintf(os.Stderr, "AI_FP kind=%s status=%d host=%s path=%s trusted=%t challenge=%t region=%s ed=%s xg=%s claude_marker=%t login_marker=%t\n", kind, resp.StatusCode, host, path, trusted, challenge, region, ed, xg, strings.Contains(lower, "claude"), strings.Contains(lower, "sign in") || strings.Contains(lower, "log in") || strings.Contains(lower, "login") || strings.Contains(lower, "__next_data__"))
	}
'''
assert s.count(needle) == 1
p.write_text(s.replace(needle, insert + needle))
