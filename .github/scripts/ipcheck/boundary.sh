#!/usr/bin/env bash
# Purely synthetic responses. Upstream functions are not changed.
set -u
src="$1"
set -- --no-color
source <(sed '$d' "$src")
first_ip() { :; }
route_summary() { :; }
trace_compact() { printf '%s' 'trace_unavailable'; }
add_row() { printf '%s|%s|%s\n' "$2" "$4" "$5"; }
curl_body() { printf '%s' 'generic error page'; }
curl_follow_body() { printf '%s' '"countryCode":"US" Premium is not available'; }
http_code_url() { printf '403 https://example.invalid/'; }
expect() { if [ "$1" != "$2" ]; then printf 'Expected %s; got %s\n' "$2" "$1" >&2; exit 1; fi; printf 'PASS %s\n' "$1"; }
expect "$(check_chatgpt)" 'ChatGPT|UNLOCKED|-'
expect "$(check_youtube)" 'YouTube|UNLOCKED|US'
expect "$(check_http_service AI Gemini gemini.google.com /)" 'Gemini|REACHABLE|-'
expect "$(check_trace_ai Claude claude.ai)" 'Claude|REACHABLE|-'
