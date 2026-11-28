#!/bin/bash
set -euo pipefail
PKG=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$PKG/../.." && pwd)
GO=${GO:-"$ROOT/build/go-toolchain/go/bin/go"}
GO_SOURCE=${GO_SOURCE:-"$ROOT/build/gobgp-main"}
GOBGPD=${GOBGPD:-"$ROOT/build/gobgp-main-bin"}
GOBGPD_FIXED=${GOBGPD_FIXED:-"$ROOT/build/gobgp-api-fixed-bin"}
GOBGP=${GOBGP:-"$ROOT/build/gobgp-main-cli"}
OUT=${OUT:-"$ROOT/build/F003-manual"}
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p "$OUT"
(cd "$GO_SOURCE" && "$GO" build -o "$OUT/client" "$PKG/client.go")
python3 -m bgptopofuzz compile "$PKG/topology/experiment.json" --output "$OUT/compiled"
commit=$(git -C "$GO_SOURCE" rev-parse HEAD)
for label in original fixed; do
  if [ "$label" = original ]; then binary=$GOBGPD; expected=3; else binary=$GOBGPD_FIXED; expected=0; fi
  extra=()
  if [ "$label" = fixed ]; then extra=(--source-patch "$PKG/fix/apiutil-zero-segment.patch"); fi
  set +e
  python3 -m bgptopofuzz run-gobgp-structured "$OUT/compiled" "$binary" "$OUT/client" \
    "$PKG/case.json" --gobgp-cli "$GOBGP" --source-commit "$commit" "${extra[@]}" \
    --output "$OUT/evidence/$label" > "$OUT/$label-cli.log" 2>&1
  rc=$?
  set -e
  printf '%s exit=%d expected_exit=%d\n' "$label" "$rc" "$expected"
  [ "$rc" -eq "$expected" ] || { cat "$OUT/$label-cli.log" >&2; exit 1; }
done
python3 "$PKG/verify_evidence.py" --evidence-root "$OUT/evidence" --output "$OUT/verification.json"
