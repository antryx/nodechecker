#!/usr/bin/env bash
# Load the pinned upstream definitions but do not execute its main, which probes IP quality and DNSBL.
set -u
source_path="$1"; proxy="$2"; service="$3"
set -- --proxy "http://$proxy" --timeout 12 --no-color
source <(sed '$d' "$source_path")
# Avoid upstream's separate local DNS/interface probes; constrain redirects and proxy bypass.
first_ip() { :; }
route_summary() { :; }
curl() { command curl --disable --noproxy '' --proto '=https' --proto-redir '=https' "$@"; }
add_row() { printf '%s\t%s\t%s\n' "$2" "$4" "$5"; }
case "$service" in
 Netflix) check_netflix;; DisneyPlus) check_disney;; PrimeVideo) check_prime;; YouTube) check_youtube;; TikTok) check_tiktok;; ChatGPT) check_chatgpt;;
 Reddit) check_http_service STREAM Reddit www.reddit.com /;; Max) check_http_service STREAM Max max.com /;; Hulu) check_http_service STREAM Hulu hulu.com /;; DAZN) check_http_service STREAM DAZN dazn.com /;; DMM) check_http_service STREAM DMM dmm.com /;; Bilibili) check_http_service STREAM Bilibili www.bilibili.com /;; TVB) check_http_service STREAM TVB mytvsuper.com /;; Bahamut) check_http_service STREAM Bahamut gamer.com.tw /;;
 Sora) check_trace_ai Sora sora.com;; Claude) check_trace_ai Claude claude.ai;; Gemini) check_http_service AI Gemini gemini.google.com /;; AI-Studio) check_http_service AI AI-Studio aistudio.google.com /;; Copilot) check_trace_ai Copilot copilot.microsoft.com;; Grok) check_trace_ai Grok grok.com;; Perplexity) check_http_service AI Perplexity perplexity.ai /;; Poe) check_http_service AI Poe poe.com /;;
 *) echo 'unknown service' >&2; exit 2;;
esac
