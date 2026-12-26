set -eu
python3 -IB verify.py >download.log
for VERSION in 3.11 3.12 3.13; do
export VERSION
for c in source_check audit volume_check proxy_check anchors negative tail_review paired stage_export; do
 python3 -IB "$c.py" >"$VERSION-$c.log"
 tail -1 "$VERSION-$c.log"
done
done
python3 -IB matrix.py
python3 -IB span.py
python3 -IB totals.py
