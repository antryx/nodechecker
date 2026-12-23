#!/usr/bin/env bash
# 在隔离 worktree 中一次应用 TARGET_SHA 相对 BASE_SHA 的完整修复，
# 并并行执行各包测试，最后执行全仓测试。不会修改当前 branch 或工作树。
#
# 用法（在 Actions 的 remote job 中，默认工作目录为 src）：
#   bash ../scripts/audit-batch/run.sh
# 也可在本地指定：
#   TARGET_SHA=<commit> BASE_SHA=<commit> bash scripts/audit-batch/run.sh
set -u -o pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
# BASE_SHA 的默认值是一次性审计锚点；复用本脚本跑新一轮审计时请显式传入 BASE_SHA。
BASE_SHA=${BASE_SHA:-6f65062148a45f243ea9fc50a773a5d7c6731dc8}
TARGET_SHA=${TARGET_SHA:-${GITHUB_SHA:-$(git -C "$ROOT" rev-parse HEAD)}}
TMPDIR_BATCH=$(mktemp -d "${TMPDIR:-/tmp}/nodechecker-audit-batch.XXXXXX")
WORKTREE="$TMPDIR_BATCH/worktree"
SUMMARY="$TMPDIR_BATCH/summary.txt"
FAILED=0

cleanup() {
  if [ -n "${WORKTREE:-}" ] && [ -d "$WORKTREE" ]; then
    git -C "$ROOT" worktree remove --force "$WORKTREE" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMPDIR_BATCH"
}
trap cleanup EXIT

fail() {
  printf 'batch_error=%s\n' "$1" | tee -a "$SUMMARY"
  exit 1
}

[ -d "$ROOT/src" ] || fail "repository root not found: $ROOT"
git -C "$ROOT" cat-file -e "$TARGET_SHA^{commit}" 2>/dev/null || fail "target commit not found: $TARGET_SHA"
if ! git -C "$ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null; then
  git -C "$ROOT" fetch --no-tags origin "$BASE_SHA" || fail "cannot fetch base: $BASE_SHA"
fi

printf 'batch_base=%s\nbatch_target=%s\n' "$BASE_SHA" "$TARGET_SHA" | tee "$SUMMARY"
# 直接由两个 commit 生成 patch，避免把生成的补丁文件重复纳入 Git。
git -C "$ROOT" diff --binary --full-index "$BASE_SHA" "$TARGET_SHA" > "$TMPDIR_BATCH/changes.patch" \
  || fail "cannot generate target patch"

git -C "$ROOT" worktree add --detach "$WORKTREE" "$BASE_SHA" >/dev/null \
  || fail "cannot create isolated worktree"
if [ -s "$TMPDIR_BATCH/changes.patch" ]; then
  git -C "$WORKTREE" apply --whitespace=nowarn "$TMPDIR_BATCH/changes.patch" \
    || fail "target patch does not apply to base"
fi
# 新增/删除文件也要纳入比较；验证隔离树与目标 commit 完全一致。
git -C "$WORKTREE" add -A || fail "cannot stage isolated result"
if ! git -C "$WORKTREE" diff --cached --quiet "$TARGET_SHA"; then
  git -C "$WORKTREE" diff --cached --stat "$TARGET_SHA" || true
  fail "isolated tree differs from target commit"
fi
printf 'batch_patch=applied_and_verified\n' | tee -a "$SUMMARY"

run_group() {
  local name=$1
  shift
  local log="$TMPDIR_BATCH/$name.log"
  local status="$TMPDIR_BATCH/$name.status"
  (
    set +e
    cd "$WORKTREE/src" || exit 125
    "$@" >"$log" 2>&1
    rc=$?
    printf '%s\n' "$rc" >"$status"
    exit 0
  ) &
}

# 各包并行，避免把一次 Actions 运行拆成多个来回。
run_group parser go test ./internal/parser -count=1 -timeout=10m
run_group unlock go test ./internal/unlock -count=1 -timeout=10m
run_group tester go test ./internal/tester -count=1 -timeout=10m
run_group config_validate go test ./internal/config ./internal/validate -count=1 -timeout=10m
run_group exporter go test ./internal/exporter -count=1 -timeout=10m
run_group vet go vet ./...
run_group windows_build env CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o "$TMPDIR_BATCH/node-checker-windows.exe" .
wait || true

for name in parser unlock tester config_validate exporter vet windows_build; do
  rc=$(cat "$TMPDIR_BATCH/$name.status" 2>/dev/null || printf '125')
  printf 'batch_group=%s status=%s\n' "$name" "$rc" | tee -a "$SUMMARY"
  if [ "$rc" != 0 ]; then
    FAILED=1
    printf '\n--- %s log (tail) ---\n' "$name" >&2
    tail -80 "$TMPDIR_BATCH/$name.log" >&2 || true
  fi
done

# 即使某个分组失败也继续跑全仓测试，一次返回完整证据。
(
  set +e
  cd "$WORKTREE/src" || exit 125
  go test ./... -count=1 -timeout=20m >"$TMPDIR_BATCH/full.log" 2>&1
  rc=$?
  printf '%s\n' "$rc" >"$TMPDIR_BATCH/full.status"
  exit 0
) &
wait || true
FULL_RC=$(cat "$TMPDIR_BATCH/full.status" 2>/dev/null || printf '125')
printf 'batch_full status=%s\n' "$FULL_RC" | tee -a "$SUMMARY"
if [ "$FULL_RC" != 0 ]; then
  FAILED=1
  printf '\n--- full test log (tail) ---\n' >&2
  tail -120 "$TMPDIR_BATCH/full.log" >&2 || true
fi

if [ "$FAILED" -ne 0 ]; then
  printf 'batch_result=FAIL\n' | tee -a "$SUMMARY"
  exit 1
fi
printf 'batch_result=PASS\n' | tee -a "$SUMMARY"
