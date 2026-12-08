#!/usr/bin/env bash
# Runs one shard of the Go tests for the go job in ci.yml. Each shard runs
# on its own runner against its own PostgreSQL, so the slowest packages no
# longer share four cores and one database with everything else.
#
#   tools/ci/go-test-shard.sh split ./internal/store 1 2   half of internal/store, by recorded time
#   tools/ci/go-test-shard.sh api 1 3   the same as split ./internal/api 1 3
#   tools/ci/go-test-shard.sh pkg ./internal/notify
#   tools/ci/go-test-shard.sh rest      every package not given a shard above
#
# Shards of one package split its top-level tests by the run times recorded
# in tools/ci/test-times.json (tools/testshard: longest first, onto the
# shard with the least time so far), so the shards finish together. Together
# they run every test exactly once; a new test counts as a median one until
# the times are refreshed with `make test-times`.
#
# With AFFECTED naming a file from tools/affected (pull requests), a shard
# runs only the packages listed there and skips the rest; a file holding
# "all", or no AFFECTED, runs everything (main and releases).
set -euo pipefail

flags=(-race -count=1 -timeout 40m)
# Packages with shards of their own (keep in step with the matrix in ci.yml).
own='/internal/(api|intel|store|notify)$'

selecting() { [ -n "${AFFECTED:-}" ] && [ "$(cat "$AFFECTED")" != all ]; }

# wanted PKG: whether this run tests import path PKG.
wanted() { ! selecting || grep -qxF "$1" "$AFFECTED"; }

split() { # PATH N OF
  local dir=${1:?} n=${2:?} of=${3:?} pkg names
  pkg=$(go list "$dir")
  wanted "$pkg" || { echo "$dir: skipped, this change cannot reach its tests (tools/affected)"; return; }
  names=$(go test -race -list '^Test' "$dir" |
    go run ./tools/testshard -pkg "$pkg" -shard "$n" -of "$of" -times tools/ci/test-times.json)
  [ -n "$names" ] || { echo "no tests in shard $n of $of of $dir" >&2; exit 1; }
  echo "$dir shard $n of $of: $(echo "$names" | wc -l) tests"
  go test "${flags[@]}" -run "^($(echo "$names" | paste -sd '|' -))\$" "$dir"
}

case "${1:?usage: go-test-shard.sh split PATH N OF | api N OF | pkg PATH | rest}" in
split)
  split "${2:?}" "${3:?}" "${4:?}"
  ;;
api)
  split ./internal/api "${2:?}" "${3:?}"
  ;;
pkg)
  if wanted "$(go list "${2:?}")"; then
    go test "${flags[@]}" "$2"
  else
    echo "$2: skipped, this change cannot reach its tests (tools/affected)"
  fi
  ;;
rest)
  pkgs=$(go list ./... | grep -Ev "$own")
  if selecting; then
    pkgs=$(grep -xF -f "$AFFECTED" <<<"$pkgs" || true)
    echo "testing $(grep -c . <<<"$pkgs" || true) of the packages this shard covers (tools/affected)"
  fi
  if [ -n "$pkgs" ]; then
    # shellcheck disable=SC2086 # one argument per package
    go test "${flags[@]}" $pkgs
  fi
  ;;
*)
  echo "unknown shard kind: $1" >&2
  exit 2
  ;;
esac
