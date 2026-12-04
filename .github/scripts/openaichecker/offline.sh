#!/usr/bin/env bash
# All network-facing curl calls are intercepted. Only synthetic documents and
# TEST-NET / documentation IPv6 inputs are used; no subscriptions are read.
set -u
SOURCE=$1
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
curl() { return 22; }
load() { source <(sed '$d' "$SOURCE"); setup_colors; }
fail() { echo "FAIL $*" >&2; exit 1; }
expect() { [ "$1" = "$2" ] || fail "$3: expected [$2], got [$1]"; printf 'PASS %s\n' "$3"; }

(
 load
 fetch_cached() { return 1; }
 load_supported
 expect "$LIST_MODE" snapshot 'failed list fetch uses snapshot'
 is_supported US || fail 'US absent from synthetic snapshot case'
 if is_supported CN; then fail 'CN unexpectedly present in snapshot'; fi
) || exit 1

fixture="$WORK/duplicate.md"
for _ in $(seq 1 100); do echo '- United States'; done > "$fixture"
echo '- Atlantis (Fictional)' >> "$fixture"
(
 load
 fetch_cached() { printf '%s\n' "$fixture"; }
 load_supported
 expect "$LIST_MODE" live '100 repeated mapped names pass count gate'
 expect "$SUPPORTED_COUNT" 1 '100 repeats collapse to one unique region'
 expect "$UNMAPPED" 'Atlantis (Fictional)' 'unknown names reported'
 if is_supported GB; then fail 'synthetic list should not include GB'; fi
) || exit 1

(
 load
 CACHE_DIR="$WORK/cache"; mkdir -p "$CACHE_DIR"
 cp "$fixture" "$CACHE_DIR/supported-countries.md"
 touch -t 202001010000 "$CACHE_DIR/supported-countries.md"
 load_supported
 expect "$LIST_MODE" live 'stale cache labeled live after curl failures'
 expect "$SUPPORTED_COUNT" 1 'stale cache parsed as supported list'
) || exit 1

(
 load
 CACHE_DIR="$WORK/cache"; USE_CACHE=0
 load_supported
 expect "$LIST_MODE" live '--no-cache falls back to stale local file when fetch fails'
 expect "$SUPPORTED_COUNT" 1 'stale file remains selected despite no-cache'
) || exit 1

cat > "$WORK/cidrs.json" <<'DATA'
{"prefixes":{"ipv4":["203.0.113.128/25"],"ipv6":["2001:db8::/32"]}}
DATA
(
 load
 fetch_cached() { printf '%s\n' "$WORK/cidrs.json"; }
 for spec in '203.0.113.128 4 0' '203.0.113.255 4 0' '203.0.113.127 4 1' '2001:db8::1 6 0' '2001:db9::1 6 1'; do
  set -- $spec
  ip_in_country "$1" XX "$2"; got=$?
  expect "$got" "$3" "CIDR $1"
 done
) || exit 1

(
 load
 SUPPORTED_CODES=$'US\nGB'
 trace() { printf '203.0.113.7\tUS'; }
 geoip() { printf 'synthetic-org\tZZ'; }
 ip_in_country() { return 1; }
 check_family 4 IPv4 > "$WORK/disagree.out"
 expect "$EXIT_CODE" 0 'country disagreement does not change supported exit'
 grep -q 'SUPPORTED.*US is on' "$WORK/disagree.out" || fail 'supported verdict missing'
 grep -q 'sources disagree' "$WORK/disagree.out" || fail 'disagreement warning missing'
 printf 'PASS simulated disagreement is separately reported\n'
) || exit 1

(
 load
 SUPPORTED_CODES=$'US\nGB'
 trace() { printf '203.0.113.7\tZZ'; }
 geoip() { return 1; }
 ip_in_country() { return 2; }
 check_family 4 IPv4 > "$WORK/unknown.out"
 expect "$EXIT_CODE" 1 'unrecognized nonempty edge code classified unsupported'
 grep -q 'NOT SUPPORTED' "$WORK/unknown.out" || fail 'expected NOT SUPPORTED'
) || exit 1

# The script evaluates IPv4 then IPv6; a later failure overwrites EXIT_CODE.
run_order() (
 load
 load_supported() { LIST_MODE=snapshot;SUPPORTED_CODES=US;SUPPORTED_COUNT=1; }
 geoip() { return 1; }
 ip_in_country() { return 2; }
 trace() {
  if [ "$1" = 4 ]; then
   if [ "$ORDER" = unsupported_first ]; then printf '203.0.113.7\tZZ'; else printf '203.0.113.7\t'; fi
  else
   if [ "$ORDER" = unsupported_first ]; then printf '2001:db8::1\t'; else printf '2001:db8::1\tZZ'; fi
  fi
 }
 main
)
ORDER=unsupported_first run_order > "$WORK/order1.out"; r=$?
expect "$r" 2 'later undetermined overwrites earlier unsupported'
ORDER=undetermined_first run_order > "$WORK/order2.out"; r=$?
expect "$r" 1 'later unsupported overwrites earlier undetermined'
grep -q 'NOT SUPPORTED' "$WORK/order1.out" && grep -q 'UNDETERMINED' "$WORK/order1.out" || fail 'missing mixed verdicts'
printf 'PASS synthetic scenarios complete without network or subscriptions\n'
