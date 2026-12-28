import copy,sys,json,hashlib,zipfile
from pathlib import Path
src=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(src/'predelete'),str(src)]
from receipt_diagnostics import replay_resource,export,lifecycle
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
  payloads={s:z.read(s+'.json') for s in ONLINE}
  rows=[json.loads(v) for v in payloads.values()]
  old=json.loads(z.read('measurement.json'))
  result=export(payloads,ONLINE,json.loads(z.read('volume')),old['identity'],z.read,z.namelist(),'cgroupfs')
  if [s['raw'] for s in result['stages']]!=[s['raw'] for s in old['stages']]:
   raise ValueError('classification drift')
  print(artifact,result['lifecycle'])
  def reject(reason,items=rows,names=None,replace=None):
   def read(k):
    return json.dumps(replace[k]).encode() if replace and k in replace else z.read(k)
   try:lifecycle(items,z.namelist() if names is None else names,read,'cgroupfs')
   except ValueError as e:
    if str(e)!=reason:raise
    print(artifact,'rejected',reason)
   else:raise ValueError('accepted '+reason)
  hidden=copy.deepcopy(rows)
  hidden[0]['journal']['callbacks']=1
  del hidden[0]['journal']['callback_sha256']['2']
  reject('callback coverage',hidden)
  files=z.namelist()
  files.remove(rows[-1]['id']+'/2/result')
  reject('callback coverage',names=files)
  reject('duplicate path',names=files+[files[0]])
  reject('shutdown',replace={'shutdown.json':dict(status=0,scope_exists=True)})
  reject('lost callbacks',replace={'losses':['missing']})
  end=json.loads(z.read('scope-close'))
  end['counts']['pids.events']['max']+=1
  reject('final scope',replace={'scope-close':end})
  drift=copy.deepcopy(rows)
  drift[1]['outer_before']['counts']['pids.events']['max']+=1
  reject('outer history',drift)
  drift=copy.deepcopy(rows)
  drift[1]['outer_before']['at']=rows[0]['closed']['at']
  reject('scope clock',drift)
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
