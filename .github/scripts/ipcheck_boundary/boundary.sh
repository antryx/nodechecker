#!/usr/bin/env bash
set -u
source_path="$1"
set -- --no-color
source <(sed '$d' "$source_path")
first_ip() { :; }
route_summary() { :; }
trace_compact() { printf trace_unavailable; }
add_row() { printf '%s|%s|%s\n' "$2" "$4" "$5"; }
curl_body() { printf 'generic error page'; }
curl_follow_body() { printf '%s' "$SYNTHETIC_BODY"; }
http_code_url() { printf '403 https://example.invalid/'; }
expect() { if [ "$1" != "$2" ]; then printf 'Expected %s; got %s\n' "$2" "$1" >&2; exit 1; fi; printf 'PASS %s\n' "$1"; }
expect "$(check_chatgpt)" 'ChatGPT|UNLOCKED|-'
SYNTHETIC_BODY='"countryCode":"US" Premium is not available'; expect "$(check_youtube)" 'YouTube|UNLOCKED|US'
SYNTHETIC_BODY='"GL":"US"'; expect "$(check_youtube)" 'YouTube|UNLOCKED|GL'
SYNTHETIC_BODY='"region":"US" captcha'; expect "$(check_tiktok)" 'TikTok|UNLOCKED|US'
expect "$(check_http_service AI Gemini gemini.google.com /)" 'Gemini|REACHABLE|-'
expect "$(check_trace_ai Claude claude.ai)" 'Claude|REACHABLE|-'
