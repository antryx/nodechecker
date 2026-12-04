#!/usr/bin/env bash
# Execute a single extracted original function. curl must go through the indexed
# node proxy, with URL-protocol restrictions; diagnostics omit data and headers.
set -u
funcs=$1 proxy=$2 target=$3
case "$proxy" in http://127.0.0.1:[0-9]*) ;; *) echo 'invalid proxy' >&2; exit 2;; esac
case "$target" in WebTest_OpenAI|WebTest_Gemini|WebTest_Claude|MediaUnlockTest_PrimeVideo|MediaUnlockTest_ViuCom|MediaUnlockTest_Dazn|MediaUnlockTest_BilibiliHKMCTW|MediaUnlockTest_AbemaTV|MediaUnlockTest_HamiVideo|MediaUnlockTest_4GTV|MediaUnlockTest_KKTV|MediaUnlockTest_ParamountPlus|MediaUnlockTest_PeacockTV|MediaUnlockTest_HotStar|MediaUnlockTest_unext|MediaUnlockTest_LineTVTW) ;; *) echo 'invalid target' >&2; exit 2;; esac
source "$funcs"
CURL_DEFAULT_OPTS=''
USE_IPV6=0
Font_Red='' Font_Green='' Font_Yellow='' Font_Suffix=''
curl() {
    local trace host='' arg rc status
    trace=$(mktemp "${TMPDIR:-/tmp}/lmc-trace.XXXXXXXX") || return 2
    for arg in "$@"; do
        if [[ "$arg" =~ ^https://([^/:?#]+) ]]; then host=${BASH_REMATCH[1]}; break; fi
    done
    # All curl data go to private temporary trace; only host, response codes,
    # and curl exit code are emitted, then the trace is deleted.
    command curl "$@" --proxy "$proxy" --noproxy '' --proto '=https' --proto-redir '=https' --connect-timeout 6 --max-time 15 --retry 0 --trace-ascii "$trace"
    rc=$?
    status=$(awk '/^[0-9a-f]+: HTTP\/[0-9.]+ [0-9][0-9][0-9]/ {print $3}' "$trace" | paste -sd, -)
    printf 'CURL host=%s exit=%s http=%s\n' "${host:-unknown}" "$rc" "${status:-none}" >&2
    rm -f "$trace"
    return "$rc"
}
"$target"
