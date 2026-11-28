#!/bin/bash
set -euo pipefail

PKG=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$PKG/../.." && pwd)
GOBGPD=${GOBGPD:-"$ROOT/build/gobgp-main-bin"}
GOBGP=${GOBGP:-"$ROOT/build/gobgp-main-cli"}
PROTO_FUZZER=${PROTO_FUZZER:-"$ROOT/build/protocol-fuzzer-rootless/protofuzzer"}
OUT=${OUT:-"$ROOT/build/F001-manual"}
TARGET=${1:-all}

case "$TARGET" in
  as0|control|all) ;;
  *) printf 'usage: %s [as0|control|all]\n' "$0" >&2; exit 2;;
esac
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p "$OUT"

run_one() {
  local label=$1 spec=$2 case_id=$3 actual expected
  actual="$OUT/$label"
  python3 -m bgptopofuzz compile "$PKG/topology/$spec" --output "$actual/compiled"
  python3 -m bgptopofuzz project-fuzzer "$actual/compiled" --output "$actual/base-projection"
  python3 -m bgptopofuzz project-malformed "$actual/compiled" "$actual/base-projection" \
    "$case_id" --catalog "$PKG/cases.json" --output "$actual/projection"
  set +e
  python3 -m bgptopofuzz run-gobgp-case "$actual/compiled" "$actual/projection" "$GOBGPD" \
    --gobgp-cli "$GOBGP" --protofuzzer "$PROTO_FUZZER" --output "$OUT/evidence/$label" \
    > "$actual/cli.log" 2>&1
  local rc=$?
  set -e
  cp "$OUT/evidence/$label/runtime/down.stdout.txt" "$OUT/evidence/$label/runtime-down.log"
  cp "$OUT/evidence/$label/runtime/topo_up.log" "$OUT/evidence/$label/runtime-up.log"
  cp "$OUT/evidence/$label/gobgpd.log" "$OUT/evidence/$label/gobgpd-X.log"
  cp "$OUT/evidence/$label/runtime/N/gobgpd.log" "$OUT/evidence/$label/gobgpd-N.log"
  if [ "$label" = as0 ]; then expected=3; else expected=0; fi
  printf '%s exit=%d expected_exit=%d record=%s\n' "$label" "$rc" "$expected" \
    "$OUT/evidence/$label/run-record.json"
  [ "$rc" -eq "$expected" ] || {
    printf 'unexpected status; inspect %s\n' "$actual/cli.log" >&2
    return 1
  }
}

if [ "$TARGET" = as0 ] || [ "$TARGET" = all ]; then
  run_one as0 as0.json prepend-as0
fi
if [ "$TARGET" = control ] || [ "$TARGET" = all ]; then
  run_one control nonzero.json prepend-nonzero
fi
if [ "$TARGET" = all ]; then
  if [ "${EXPECT_CONFIG_REJECT:-0}" = 1 ]; then
    python3 "$PKG/fix/verify_runtime.py" --evidence-root "$OUT/evidence" \
      --output "$OUT/verification.json"
  else
    python3 "$PKG/verify_evidence.py" --evidence-root "$OUT/evidence" \
      --output "$OUT/verification.json"
  fi
fi
