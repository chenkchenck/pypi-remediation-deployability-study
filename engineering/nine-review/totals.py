import pathlib,json,collections
rows=[r for v in ('3.11','3.12','3.13') for r in json.loads(pathlib.Path(v+'-paired.json').read_bytes())]
assert len(rows)==len({r['execution_id'] for r in rows})==27
for key in ['peak_delta','current_delta','post_delete_change','pre_delete_leaf_change']:
    print(key,collections.Counter(tuple(r[key]) if isinstance(r[key],list) else r[key] for r in rows))
print('paired read differences, bytes; not causal or production evidence')
