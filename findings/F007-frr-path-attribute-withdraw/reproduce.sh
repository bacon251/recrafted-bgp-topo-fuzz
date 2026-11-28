#!/bin/bash
set -euo pipefail
PKG=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$PKG/../.." && pwd)
FRR_ROOT=${FRR_ROOT:-"$ROOT/build/frr-master-20261128-root"}
PROTO_FUZZER=${PROTO_FUZZER:-"$ROOT/build/protocol-fuzzer-rootless/protofuzzer"}
OUT=${OUT:-"$ROOT/build/F007-manual"}
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p "$OUT"
for spec in withdraw baseline; do
  input=withdraw
  if [ "$spec" = baseline ]; then input=accept; fi
  python3 -m bgptopofuzz compile "$PKG/topology/$input.json" --frr --frr-version 10.9.0-dev \
    --output "$OUT/$spec-compiled"
  python3 -m bgptopofuzz project-fuzzer "$OUT/$spec-compiled" --output "$OUT/$spec-base-projection"
  python3 -m bgptopofuzz project-malformed "$OUT/$spec-compiled" "$OUT/$spec-base-projection" \
    originator-id-valid --catalog "$PKG/cases.json" --output "$OUT/$spec-projection"
  python3 -m bgptopofuzz daemon-check "$OUT/$spec-compiled" --frr-root "$FRR_ROOT" \
    --output "$OUT/$spec-daemon" > "$OUT/$spec-daemon.log" 2>&1
  python3 -m bgptopofuzz extract-constraints "$OUT/$spec-compiled" "$OUT/$spec-daemon" \
    --output "$OUT/$spec-constraints.json" >> "$OUT/$spec-daemon.log" 2>&1
  set +e
  python3 -m bgptopofuzz run-group "$OUT/$spec-compiled" "$OUT/$spec-projection" \
    "$OUT/$spec-constraints.json" --frr-root "$FRR_ROOT" --protofuzzer "$PROTO_FUZZER" \
    --output "$OUT/evidence/$spec" --replays 2 > "$OUT/$spec-group.log" 2>&1
  rc=$?
  set -e
  if [ "$spec" = withdraw ]; then expected=3; else expected=0; fi
  printf '%s exit=%d expected=%d\n' "$spec" "$rc" "$expected"
  [ "$rc" -eq "$expected" ] || { cat "$OUT/$spec-group.log" >&2; exit 1; }
done
python3 "$PKG/verify_evidence.py" --evidence-root "$OUT/evidence" --intermediate "$OUT" \
  --output "$OUT/verification.json"
