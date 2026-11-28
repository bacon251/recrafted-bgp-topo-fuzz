#!/bin/bash
set -euo pipefail
PKG=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$PKG/../.." && pwd)
FRR_ROOT=${FRR_ROOT:-"$ROOT/build/frr-current-root"}
PROTO_FUZZER=${PROTO_FUZZER:-"$ROOT/build/protocol-fuzzer-rootless/protofuzzer"}
OUT=${OUT:-"$ROOT/build/F005-manual"}
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p "$OUT"
for label in positive control; do
  if [ "$label" = positive ]; then spec=base; else spec=control; fi
  python3 -m bgptopofuzz compile "$PKG/topology/$spec.json" --frr --frr-version 10.9.0-dev \
    --output "$OUT/$label-compiled"
  python3 -m bgptopofuzz project-fuzzer "$OUT/$label-compiled" --output "$OUT/$label-base-projection"
  python3 -m bgptopofuzz project-malformed "$OUT/$label-compiled" "$OUT/$label-base-projection" \
    community-input-control --catalog "$PKG/case.json" --output "$OUT/$label-projection"
  python3 -m bgptopofuzz daemon-check "$OUT/$label-compiled" --frr-root "$FRR_ROOT" \
    --output "$OUT/$label-daemon" > "$OUT/$label-daemon.log" 2>&1
  python3 -m bgptopofuzz extract-constraints "$OUT/$label-compiled" "$OUT/$label-daemon" \
    --output "$OUT/$label-constraints.json" >> "$OUT/$label-daemon.log" 2>&1
  set +e
  python3 -m bgptopofuzz run-group "$OUT/$label-compiled" "$OUT/$label-projection" \
    "$OUT/$label-constraints.json" --frr-root "$FRR_ROOT" --protofuzzer "$PROTO_FUZZER" \
    --output "$OUT/evidence/$label" --replays 2 > "$OUT/$label-group.log" 2>&1
  rc=$?
  set -e
  if [ "$label" = positive ]; then expected=3; else expected=0; fi
  printf '%s exit=%d expected_exit=%d\n' "$label" "$rc" "$expected"
  [ "$rc" -eq "$expected" ] || { cat "$OUT/$label-group.log" >&2; exit 1; }
done
identity_args=()
if [ -n "${SOURCE_IDENTITY:-}" ]; then
  identity_args=(--source-identity "$SOURCE_IDENTITY")
fi
python3 "$PKG/verify_evidence.py" --evidence-root "$OUT/evidence" "${identity_args[@]}" --output "$OUT/verification.json"
