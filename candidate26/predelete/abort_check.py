"""Isolated synthetic exit control. Never converts incomplete evidence to success."""
import json,os,sys,re,hashlib
from pathlib import Path
STAGE='artifact_acquisition'
SCRIPT="import sys;print('synthetic-interruption',flush=True);sys.exit(137)"

def check(ok,reason):
    if not ok:raise ValueError(reason)

def refuse_reuse(out):
    from volume_guard import claim
    active=out/'stage2-volumes/active.json'
    check(active.is_file() and not active.is_symlink(),'no active marker')
    prior=active.read_bytes()
    check(str(out)==os.environ['RUNNER_TEMP'],'journal scope')
    try:
        with claim({}):
            raise AssertionError('unsafe reuse')
    except RuntimeError as error:
        check(str(error)=='prior volume not released','wrong reuse rejection')
    check(active.read_bytes()==prior,'changed marker')
    return hashlib.sha256(prior).hexdigest()

def review(read,names,identity):
    from admission26 import BOOT
    from receipt_diagnostics import aborted,project
    from request_window import unique
    from ancestry import expected_cases
    def load(name):return json.loads(read(name),object_pairs_hook=unique)
    stages=expected_cases('--closed-nine')
    v=load('volume')
    guard=v['volume_guard']
    check(guard['status']=='incomplete' and guard['error_type']=='ValueError' and
          v['cleanup'] is v['detached'] is v['proxy_removed'] is v['bridge']['removed'] is True,'cleanup status')
    check(load('layer-detached')['detached'] is True and load('losses')==[] and
          load('shutdown.json')==dict(status=0,scope_exists=False) and
          load('manager-shutdown')==dict(status=0,clean=True),'shutdown')
    check(not {'cell-released','measurement.json','late_review.json','windows'}.intersection(names)
          and [r['stage'] for r in v['records']]==list(stages[:2])
          and not any(s+'.json' in names for s in stages[2:]),'unexpected progression')
    check([x[0] for x in load('peer')['checks']]==['load',stages[0]+':create',stages[0]+':release',
          stages[0]+':removed',STAGE+':create',STAGE+':release','close'],'supervisor steps')
    key=guard['binding']['id']
    check(re.fullmatch('[0-9a-f]{32}',key),'marker id')
    marker=read('stage2-volumes/active.json')
    check(read('stage2-volumes/'+key+'.start.json')==marker and
          guard['start_sha256']==hashlib.sha256(marker).hexdigest()==read('reuse-blocked').decode().strip()
          and 'stage2-volumes/'+key+'.end.json' not in names,'quarantine')
    check(json.loads(marker)['binding']==guard['binding'] and guard['binding']['execution']==v['execution_id']
          and guard['binding']['cell']==v['key']==['synthetic-private',identity['image'],'linux/amd64']
          and guard['binding']['commit']==identity['commit'] and guard['binding']['run']==identity['run_id']
          and guard['binding']['attempt']==identity['attempt']=='1','marker binding')
    for rec in v['records']:
        name=rec['stage']
        r=load(name+'.json')
        m=load('late-'+name+'.json')
        check(all(r[k]==value for k,value in identity.items()) and r['production'] is False and
              r['synthetic'] is True and r['joined_cell']==v['execution_id'] and r['stage']==name
              and r['id']==rec['container']==m['container'] and r['execution_id']==rec['execution_id']==m['execution']
              and r['removed'] is r['group_removed'] is rec['removed'] is True,'stage binding')
        check(m['run']==r['run_id'] and m['commit']==r['commit'] and m['attempt']==r['attempt']
              and m['stage']==name and m['group']==r['start']['group'] and m['reader_exit']==6
              and 'signal_ns' not in m and 'cell_released_ns' not in m,'partial status')
        lines=m['reader_raw'].splitlines()
        check(len(lines)==3 and lines[0]==m['binding'] and re.fullmatch(r'BOUND [1-9][0-9]*',lines[0])
              and re.fullmatch(r'PARTIAL( [0-9]+){25}',lines[2])
              and int(lines[2].split()[20])==m['group'][1] and lines[2].split()[1]==lines[0].split()[1],'partial transcript')
        if name!=STAGE:check(r['attached']==0 and 'interrupted' not in r,'prefix')
    prefix=['/usr/local/bin/python','-I','-S','-B','-c']
    check(r['command']==prefix+[BOOT]+prefix+[SCRIPT] and r['stdout']=='synthetic-interruption\n'
          and r['host']['NetworkMode']=='none' and not r.get('timeout') and 'forced_signal' not in r
          and r['attached']==137 and r['state']['OOMKilled'] is False,'exit control')
    check(r['interrupted']==dict(error='ValueError',reason='runtime',production_eligible=False,terminal='INCONCLUSIVE')
          and r['abort_space']['status']=='observed' and r['abort_space']['device']==v['loop'],'interrupted')
    diag=aborted(r)
    check(diag==r['abort_diagnostic'] and diag['flags']==['termination_without_oom_proof','terminal_unresolved','interrupted']
          and diag['installation_endpoint'] is diag['import_endpoint'] is None,'diagnosis')
    try:project(r)
    except ValueError as e:check(str(e)=='interrupted stage','projection error')
    else:raise ValueError('accepted interrupted stage')
    return dict(scope='synthetic',decision='HOLD',production_eligible=False,reuse=False,terminal='INCONCLUSIVE',flags=diag['flags'])

if __name__=='__main__':
    root=Path(__file__).resolve().parent
    sys.path.insert(0,str(root))
    if sys.argv[2]!='--refuse':sys.path.insert(1,str(root.parent))
    out=Path(sys.argv[1])
    if sys.argv[2]=='--refuse':
        print(refuse_reuse(out))
    else:
        ids=dict(image=sys.argv[2],run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],
                 commit=os.environ['GITHUB_SHA'],python_version=os.environ['FIXTURE_PYTHON'])
        print(json.dumps(review(lambda f:(out/f).read_bytes(),{str(f.relative_to(out)) for f in out.rglob('*')},ids),sort_keys=True))
