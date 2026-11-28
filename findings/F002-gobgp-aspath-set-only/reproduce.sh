#!/bin/bash
set -euo pipefail
PKG=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$PKG/../.." && pwd)
GOBGPD=${GOBGPD:-"$ROOT/build/gobgp-main-bin"}
GOBGP=${GOBGP:-"$ROOT/build/gobgp-main-cli"}
GOBGPD_RELEASE=${GOBGPD_RELEASE:-"$ROOT/build/gobgp-v4.11.0-bin"}
GOBGP_RELEASE=${GOBGP_RELEASE:-"$ROOT/build/gobgp-v4.11.0-cli"}
PROTO_FUZZER=${PROTO_FUZZER:-"$ROOT/build/protocol-fuzzer-rootless/protofuzzer"}
OUT=${OUT:-"$ROOT/build/F002-manual"}
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p "$OUT"
python3 -m bgptopofuzz compile "$PKG/topology/experiment.json" --output "$OUT/compiled"
python3 -m bgptopofuzz project-fuzzer "$OUT/compiled" --output "$OUT/base-projection"
for item in head:aspath-set-policy:current:3 release:aspath-set-policy:release:3 release-repeat:aspath-set-policy:release:3 sequence:aspath-sequence-policy:release:0 allow:aspath-prefix-allow-control:release:0; do
  IFS=: read -r label case_id version expected <<< "$item"
  python3 -m bgptopofuzz project-malformed "$OUT/compiled" "$OUT/base-projection" \
    "$case_id" --catalog "$PKG/cases.json" --output "$OUT/$label-projection"
  if [ "$version" = release ]; then binary=$GOBGPD_RELEASE; cli=$GOBGP_RELEASE; else binary=$GOBGPD; cli=$GOBGP; fi
  set +e
  python3 -m bgptopofuzz run-gobgp-case "$OUT/compiled" "$OUT/$label-projection" "$binary" \
    --gobgp-cli "$cli" --protofuzzer "$PROTO_FUZZER" --output "$OUT/evidence/$label" \
    > "$OUT/$label-cli.log" 2>&1
  rc=$?
  set -e
  cp "$OUT/evidence/$label/runtime/down.stdout.txt" "$OUT/evidence/$label/runtime-down.log"
  printf '%s exit=%d expected_exit=%d\n' "$label" "$rc" "$expected"
  [ "$rc" -eq "$expected" ] || { cat "$OUT/$label-cli.log" >&2; exit 1; }
done
python3 "$PKG/verify_evidence.py" --evidence-root "$OUT/evidence" --output "$OUT/verification.json"
