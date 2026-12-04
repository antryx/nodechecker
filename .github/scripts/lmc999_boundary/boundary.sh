#!/usr/bin/env bash
# Synthetic inputs only: original functions, mocked curl; no network.
set -eu
source "$1"
CURL_DEFAULT_OPTS='' USE_IPV6=0
Font_Red='' Font_Green='' Font_Yellow='' Font_Suffix=''
curl() { printf '%s' "$FAKE_RESPONSE"; }
FAKE_RESPONSE='<html>Access denied</html>'
openai=$(WebTest_OpenAI)
[[ "$openai" == *Yes* ]] || { echo 'unexpected OpenAI result'; exit 1; }
FAKE_RESPONSE='{"error":"temporarily unavailable"}'
kktv=$(MediaUnlockTest_KKTV)
[[ "$kktv" == *No* ]] || { echo 'unexpected KKTV result'; exit 1; }
abema=$(MediaUnlockTest_AbemaTV)
[[ "$abema" == *No* ]] || { echo 'unexpected Abema result'; exit 1; }
echo 'PASS: synthetic denial pages produce OpenAI Yes; missing country produces KKTV and Abema No. No external calls.'
