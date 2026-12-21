"""Cross-image identity check. No installation endpoints."""
import json, pathlib
def check(rows):
    if len(rows)!=27:raise ValueError('stage count')
    for field,n in dict(execution_id=27,container=27,joined_cell=3,artifact_id=3,python_version=3,
                        image=3,run_id=1,attempt=1,commit=1,resource_sha256=1).items():
        if len({r[field] for r in rows})!=n:raise ValueError(field)
    if len({(r['joined_cell'],r['python_version'],r['artifact_id'],r['image']) for r in rows})!=3:raise ValueError('cell drift')
    if len({(r['stage'],r['python_version']) for r in rows})!=27:raise ValueError('duplicate stage')
    for r in rows:
        if r['statistical_endpoint'] is not None or r['production_eligible'] is not False or r['synthetic'] is not True or r['measurement_validity']!='INCONCLUSIVE':
            raise ValueError('scope')
rows=[json.loads(line) for v in ('3.11','3.12','3.13') for line in pathlib.Path(v+'-synthetic.jsonl').read_text().splitlines()]
check(rows)
for k,val,msg in [('execution_id',rows[0]['execution_id'],'execution_id'),('joined_cell',rows[0]['joined_cell'],'cell drift'),
                  ('production_eligible',True,'scope'),('statistical_endpoint',0,'scope')]:
    try:check(rows[:-1]+[{**rows[-1],k:val}])
    except ValueError as e:
        if str(e)!=msg:raise
    else:raise RuntimeError(msg)
print('27 unique synthetic stages; 4 cross-checks rejected; HOLD')
