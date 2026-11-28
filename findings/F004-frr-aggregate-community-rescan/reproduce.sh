#!/bin/bash
set -euo pipefail
PKG=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$PKG/../.." && pwd)
FRR_ROOT=${FRR_ROOT:-"$ROOT/build/frr-current-root"}
FRR_FIXED=${FRR_FIXED:-"$ROOT/build/frr-aggregate-community-fix-root"}
OUT=${OUT:-"$ROOT/build/F004-manual"}
export PYTHONPATH="$ROOT:$PKG/tools${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p "$OUT"
python3 -m bgptopofuzz compile "$PKG/topology/experiment.json" --frr --frr-version 10.9.0-dev \
  --output "$OUT/compiled"
python3 -m bgptopofuzz project-fuzzer "$OUT/compiled" --output "$OUT/base-projection"
for probe in A B; do
  if [ "$probe" = A ]; then case_id=aggregate-a-community; else case_id=aggregate-b-control; fi
  python3 -m bgptopofuzz project-malformed "$OUT/compiled" "$OUT/base-projection" "$case_id" \
    --catalog "$PKG/cases.json" --output "$OUT/projection-$probe"
done
for label in rescan quiesced no-map fixed; do
  binary=$FRR_ROOT
  extra=()
  if [ "$label" = rescan ] || [ "$label" = fixed ]; then extra+=(--rescan); fi
  if [ "$label" = no-map ]; then extra+=(--no-route-map); fi
  if [ "$label" = fixed ]; then binary=$FRR_FIXED; fi
  python3 "$PKG/tools/scenario.py" "$OUT/compiled" "$OUT/projection-A" "$OUT/projection-B" \
    "$binary" "$OUT/evidence/$label" --startup-settle 10 "${extra[@]}" > "$OUT/$label.log" 2>&1
done
cp "$OUT/projection-A/seeds/P-A/wire.json" "$OUT/compiled/P-A-wire.json"
cp "$OUT/projection-B/seeds/P-B/wire.json" "$OUT/compiled/P-B-wire.json"
python3 "$PKG/tools/verify_evidence.py" "$OUT/evidence/rescan" "$OUT/evidence/quiesced" \
  "$OUT/evidence/no-map" --compiled "$OUT/compiled" --frr-root "$FRR_ROOT" \
  --frr-root "$FRR_ROOT" --frr-root "$FRR_ROOT" --output "$OUT/verification.json"
python3 - "$OUT/evidence/fixed/run-record.json" "$FRR_FIXED" <<'PY'
import json,sys
from pathlib import Path
from bgptopofuzz.frr_runtime import binary_metadata
record=json.loads(Path(sys.argv[1]).read_text())
assert record['verdict']=='NO_VIOLATION'
assert record['stack']==binary_metadata(Path(sys.argv[2]).resolve())
assert record['actual']['communities_after_withdraw']==[]
assert record['rescan_summary']['metric']==200
assert record['wire']['update_confirmed'] is True
assert record['process_alive'] is True
assert not record.get('cleanup_errors')
print(json.dumps({'fixed':'NO_VIOLATION','status':'PASS'}))
PY
