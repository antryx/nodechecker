// Package redact removes common credentials from diagnostic text.
package redact

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
)

var urls = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s"'<>]+`)
var headerSecrets = regexp.MustCompile(`(?im)\b(authorization|proxy-authorization|x-api-key|x-auth-token|cookie|set-cookie)\s*:\s*[^\r\n]+`)
var structuredSecrets = regexp.MustCompile(`(?i)(["']?(?:token|access_token|auth_token|api_key|apikey|secret|password|passwd|authorization|cookie|uuid|private[_-]?key)["']?\s*:\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,}]+)`)
var secrets = regexp.MustCompile(`(?i)\b(token|access_token|auth_token|api_key|apikey|key|secret|password|passwd|auth|authorization|uuid|sign)=([^\s&"']+)`)

// subscriptionMasker is replaced atomically before requests start; it is used
// only for diagnostics, never to mutate source data or exported node names.
var subscriptionMasker atomic.Pointer[strings.Replacer]

// SetSubscriptionSecrets adds known query values and long path segments to
// diagnostic redaction. Short/common fragments are deliberately excluded to
// limit accidental masking; this is best effort, not a security boundary.
func SetSubscriptionSecrets(rawURLs []string) {
	unique := make(map[string]bool)
	add := func(s string, minLen int) {
		if len(s) < minLen {
			return
		}
		unique[s] = true
		unique[url.QueryEscape(s)] = true
		unique[url.PathEscape(s)] = true
	}
	for _, raw := range rawURLs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !hasExplicitScheme(raw) {
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		for _, values := range u.Query() {
			for _, value := range values {
				add(value, 8)
			}
		}
		for _, part := range strings.Split(u.Path, "/") {
			add(part, 16)
		}
		if u.User != nil {
			if p, ok := u.User.Password(); ok {
				add(p, 8)
			}
		}
	}
	keys := make([]string, 0, len(unique))
	for key := range unique {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	pairs := make([]string, 0, 2*len(keys))
	for _, key := range keys {
		pairs = append(pairs, key, "[已隐藏]")
	}
	subscriptionMasker.Store(strings.NewReplacer(pairs...))
}

func hasExplicitScheme(s string) bool {
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return false
	}
	for i := 0; i < idx; i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// URL retains only scheme and host; paths, userinfo, query and fragment are secret.
// Bare DNS transport URLs (udp/tcp/tls/quic without userinfo, path, query, or fragment)
// keep their host:port so kernel DNS diagnostics remain actionable.
func URL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "[链接已隐藏]"
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https":
		return scheme + "://" + u.Host + "/[已隐藏]"
	case "udp", "tcp", "tls", "quic":
		if u.User == nil && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == "" {
			return scheme + "://" + u.Host
		}
		return scheme + "://[链接已隐藏]"
	default:
		return scheme + "://[链接已隐藏]"
	}
}

func trimTrailingUnmatchedBrackets(raw string) (string, string) {
	openCount := strings.Count(raw, "[")
	closeCount := strings.Count(raw, "]")
	end := len(raw)
	for end > 0 && raw[end-1] == ']' && closeCount > openCount {
		end--
		closeCount--
	}
	return raw[:end], raw[end:]
}

func replaceURLMatch(match string) string {
	trimmed, suffix := trimTrailingUnmatchedBrackets(match)
	return URL(trimmed) + suffix
}

func Text(s string) string {
	s = urls.ReplaceAllStringFunc(s, replaceURLMatch)
	s = headerSecrets.ReplaceAllString(s, "$1: [已隐藏]")
	s = secrets.ReplaceAllString(s, "$1=[已隐藏]")
	s = structuredSecrets.ReplaceAllString(s, "${1}[已隐藏]")
	if masker := subscriptionMasker.Load(); masker != nil {
		s = masker.Replace(s)
	}
	return s
}

// Source hides local directory components as well as remote credentials.
func Source(s string) string {
	if strings.Contains(s, "://") {
		return Text(s)
	}
	p := strings.ReplaceAll(s, `\`, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		p = p[i+1:]
	}
	return Text(p)
}
