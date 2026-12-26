from pathlib import Path
import json,statistics
rows=[r for p in Path('.').glob('3.*-tail.json') for r in json.loads(p.read_bytes())]
assert len(rows)==len({r['execution_id'] for r in rows})==27
assert all(r['terminal']=='INCONCLUSIVE' and r['production_eligible'] is False for r in rows)
for k in rows[0]:
    if not k.endswith('_ns'):continue
    xs=[r[k]/1e6 for r in rows]
    assert min(xs)>0
    print(k,'ms: min/median/max',min(xs),statistics.median(xs),max(xs))
print('quota period increments',sum(r['period_delta'] for r in rows))
