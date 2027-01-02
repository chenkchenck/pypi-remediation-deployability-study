"""Recompute observed control steps. Never serialize a synthetic control as a research result."""
import json,sys
from pathlib import Path

base=Path(__file__).resolve().parent
sys.path.insert(0,str(base/'predelete'))
from stage_replay import replay
from cold_schedule import CONFIG,ORDER
from cold_install import check_tree
from cold_target import NAME,identity as target
from request_window import require,unique,canonical
from index_evidence import digest


def check_site(volume,cell,logs):
    tree=volume['installed']
    check_tree(cell,tree)
    pin=digest(canonical(tree))
    install,smoke,archive=logs
    require(all(row['site_sha256']==pin for row in logs),'site digest')
    require(install['stdout'].splitlines()[:2]==[
        'VERIFIED_ARTIFACT_SHA256='+target()['artifact_sha256'],'INSTALLED_ARTIFACT_FILE='+NAME],
        'install identity')
    require(smoke['stdout'].strip()=='IMPORT_SMOKE_MODULES=consumer','import mapping')
    require(archive['stdout'].strip()=='evidence_archival_ready','archive marker')
    return pin


def observed(root,control,identity):
    v=control['version']
    ident=dict(run_id=identity['run_id'],commit=identity['commit'],attempt=identity['attempt'],
               python_version=v,image=CONFIG[v])
    read=lambda k:json.loads((root/k).read_bytes(),object_pairs_hook=unique)
    # Recompute expected commands, frozen dependency report, runtime state,
    # proxy receipts and per-stage diagnosis from the raw files.
    derived=replay(root,ident,cold=True)
    require(canonical(derived)==canonical(read('late_review.json')),'observer replay')
    volume=read('volume')
    cell=read('cold-before-removal.json')
    logs=[read(s+'.json') for s in ORDER]
    pin=check_site(volume,cell,logs[-3:])
    stages=[]
    for name,row,diag,resource in zip(ORDER,logs,read('measurement.json')['stages'],
                                      control['resource'],strict=True):
        require(row['stage']==resource['stage']==diag['stage']==name and
                row['execution_id']==resource['execution']==diag['execution_id'] and
                diag['source_sha256']==resource['source_sha256']==digest((root/(name+'.json')).read_bytes()),
                'control stage binding')
        require(diag['flags']==['terminal_unresolved'] and diag['measurement_validity']=='review'
                and diag['installation_endpoint'] is diag['import_endpoint'] is None
                and diag['production_eligible'] is False and row['state']['ExitCode']==row['attached']==0,
                'unresolved control')
        if name!='offline_byte_probe':
            stages.append(dict(stage=name,execution_id=row['execution_id'],exit_code=row['attached'],
                               source=diag['source_sha256'],stdout=digest(row['stdout'].encode()),
                               stderr=digest(row['stderr'].encode()),diagnosis=diag['raw'],flags=diag['flags']))
    require(len(stages)==9,'stage count')
    return dict(scope='synthetic',identity=ident,cell=volume['execution_id'],site_sha256=pin,
                control_archive=control['source'],stages=stages,installation_exit=logs[-3]['attached'],
                import_exit=logs[-2]['attached'],measurement_validity='review',terminal='INCONCLUSIVE',
                installation_endpoint=None,import_endpoint=None,production_eligible=False)


def counterexamples(root):
    """In-memory corruptions only, following a verified positive control."""
    import base64
    from copy import deepcopy
    read=lambda k:json.loads((root/k).read_bytes(),object_pairs_hook=unique)
    volume=read('volume')
    cell=read('cold-before-removal.json')
    logs=[read(s+'.json') for s in ORDER[-3:]]
    check_site(volume,cell,logs)
    refused=[]
    for reason in ('installed bytes','site digest','install identity','import mapping','archive marker'):
        mutated=deepcopy(logs)
        v=deepcopy(volume)
        if reason=='installed bytes':
            v['installed']['files']['consumer.py']=base64.b64encode(b'VALUE = 2\n').decode()
            for record in mutated:
                record['site_sha256']=digest(canonical(v['installed']))
        elif reason=='site digest':
            mutated[1]['site_sha256']='0'*64
        else:
            index={'install identity':0,'import mapping':1,'archive marker':2}[reason]
            mutated[index]['stdout']=''
        try:
            check_site(v,cell,mutated)
        except ValueError as exc:
            require(str(exc)==reason,'unexpected rejection')
            refused.append(reason)
        else:
            raise ValueError('accepted '+reason)
    return refused
