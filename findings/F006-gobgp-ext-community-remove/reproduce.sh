#!/bin/bash
set -euo pipefail
PKG=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$PKG/../.." && pwd)
GOBGPD=${GOBGPD:-"$ROOT/build/gobgp-main-bin"}
GOBGP=${GOBGP:-"$ROOT/build/gobgp-main-cli"}
PROTO_FUZZER=${PROTO_FUZZER:-"$ROOT/build/protocol-fuzzer-rootless/protofuzzer"}
OUT=${OUT:-"$ROOT/build/F006-manual"}
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p "$OUT"
for spec in remove accept; do
  python3 -m bgptopofuzz compile "$PKG/topology/$spec.json" --output "$OUT/$spec-compiled"
  python3 -m bgptopofuzz project-fuzzer "$OUT/$spec-compiled" --output "$OUT/$spec-base-projection"
done
for item in remove:remove-unmatched-rt:unmatched accept:remove-unmatched-rt:baseline remove:remove-matched-rt:matched; do
  IFS=: read -r spec case_id projection <<< "$item"
  python3 -m bgptopofuzz project-malformed "$OUT/$spec-compiled" "$OUT/$spec-base-projection" \
    "$case_id" --catalog "$PKG/cases.json" --output "$OUT/$projection-projection"
done
for item in unmatched-01:remove:unmatched:3 unmatched-02:remove:unmatched:3 \
            baseline-01:accept:baseline:0 baseline-02:accept:baseline:0 matched:remove:matched:0; do
  IFS=: read -r label spec projection expected <<< "$item"
  set +e
  python3 -m bgptopofuzz run-gobgp-case "$OUT/$spec-compiled" "$OUT/$projection-projection" \
    "$GOBGPD" --gobgp-cli "$GOBGP" --protofuzzer "$PROTO_FUZZER" --replays 1 \
    --output "$OUT/evidence/$label" > "$OUT/$label.log" 2>&1
  rc=$?
  set -e
  cp "$OUT/evidence/$label/runtime/down.stdout.txt" "$OUT/evidence/$label/runtime-down.log"
  printf '%s exit=%d expected=%d\n' "$label" "$rc" "$expected"
  [ "$rc" -eq "$expected" ] || { cat "$OUT/$label.log" >&2; exit 1; }
done
python3 "$PKG/verify_evidence.py" --evidence-root "$OUT/evidence" --intermediate "$OUT" \
  --output "$OUT/verification.json"
