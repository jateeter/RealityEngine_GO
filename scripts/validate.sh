#!/usr/bin/env bash
# Go RE/PE validation runner (RealityEngine_GO#9).
#
# Usage:
#   scripts/validate.sh        # run r0 + r1
#   scripts/validate.sh r0     # static, unit, race, and release binary build
#   scripts/validate.sh r1     # surface contract + HTTP corpus replay
#
# Exit 3 means a required external tier input (corpus directory) is unavailable.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

run_r0() {
  echo "=== Go R0: static, race unit tests, and binary build ==="
  local unfmt
  unfmt="$(gofmt -l .)"
  if [ -n "$unfmt" ]; then
    echo "FAIL: gofmt needed on:" >&2
    printf '%s\n' "$unfmt" >&2
    return 1
  fi
  go vet ./...
  go test -race ./cmd/... ./internal/engine/... ./internal/instance/... ./internal/lanetls/... ./internal/machine/... ./internal/pe/... ./internal/server/... ./internal/stream/... ./internal/surface/...
  mkdir -p bin
  go build -o bin/reality-engine ./cmd/reality-engine
  go build -o bin/perception-engine ./cmd/perception-engine
  echo "PASS: R0 complete"
}

run_r1() {
  echo "=== Go R1: surface conformance and HTTP corpus replay ==="
  local corpus="${RE_MACHINES_DIR:-$ROOT/../RealityEngine_Machines/machines}"
  if [ ! -d "$corpus" ]; then
    echo "UNAVAILABLE: corpus directory not found at $corpus (set RE_MACHINES_DIR)" >&2
    return 3
  fi
  go test -v ./internal/surface/...
  local out rc=0
  set +e
  out="$(GO_REQUIRE_CORPUS=1 RE_MACHINES_DIR="$corpus" go test -v ./internal/conformance/... 2>&1)"
  rc=$?
  set -e
  printf '%s\n' "$out"
  if [ "$rc" -ne 0 ]; then
    if grep -q 'UNAVAILABLE:' <<<"$out"; then
      return 3
    fi
    return "$rc"
  fi
  echo "PASS: R1 complete"
}

case "${1:-all}" in
  r0) run_r0 ;;
  r1) run_r1 ;;
  all)
    run_r0
    run_r1
    ;;
  *) echo "Usage: $0 [r0|r1|all]" >&2; exit 2 ;;
esac
