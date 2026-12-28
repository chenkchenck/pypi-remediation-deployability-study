import sys,json,hashlib,zipfile
from pathlib import Path
src=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(src/'predelete'),str(src)]
from receipt_diagnostics import replay_resource
from closed import ONLINE
from offline_plan import STAGES
ONLINE=STAGES[:4]+list(ONLINE)+STAGES[4:]
count=bad=accepted=0
pins={'17885761446': ('3.11', '9341eda3bade5ff51a504d25ab0b93370f5db3199dc5ca3d14731f7ca29d2f13'), '17885268765': ('3.13', '482aef85f28cd79c3a78ebbb3dfd3576013dcef9157f972f599a58d007e64f83'), '17884849398': ('3.12', '03a6823cf3c5813e778e3c20eac959290e8d6245241c2b7eb126577edd867be6')}
for artifact,(version,digest) in sorted(pins.items()):
 path=Path(sys.argv[2])/(artifact+'.zip')
 if hashlib.sha256(path.read_bytes()).hexdigest()!=digest:raise ValueError('archive hash')
 with zipfile.ZipFile(path) as z:
  if not all(s+'.json' in z.namelist() for s in ONLINE):continue
  for stage in ONLINE:
   row=json.loads(z.read(stage+'.json'))
   if (row['stage'],row['commit'],row['run_id'],row['attempt'],row['python_version'])!=(
       stage,'55b760ecb5cbed3e848778c9b0c4424e10022685','51880868594','1',version):
    raise ValueError('source identity')
   facts=replay_resource(row,z.read)
   count+=1
   for slot in row['journal']['callback_sha256']:
    name=row['id']+'/'+slot+'/result'
    original=json.loads(z.read(name))
    for change in [dict(rc=1),dict(after=[original['after'][0],row['start']['group']]),dict(checked=row['checked'])]:
     data=json.dumps(original|change).encode()
     clone=json.loads(z.read(stage+'.json'))
     clone['journal']['callback_sha256'][slot][1]=hashlib.sha256(data).hexdigest()
     try:replay_resource(clone,lambda p:data if p==name else z.read(p))
     except ValueError as e:
      if str(e)!='delete lifecycle':raise
      bad+=1
     else:accepted+=1
   print(path.stem,stage,facts['terminal'])
print(count,bad,accepted)
if count!=27 or accepted or bad!=162:sys.exit(1)
