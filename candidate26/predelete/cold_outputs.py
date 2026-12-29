"""Private volume checks. Only the fixed binary-only consumer fixture is admitted."""
import stat
from snapshot import need
from offline_plan import read
from index_evidence import digest
from cold_target import NAME,build,identity
from onefile import pinned
import report_guard


def directory(path,device,uid):
    st=path.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_dev==device and st.st_uid==uid
         and not st.st_mode&0o022,'output directory')
    return [device,st.st_ino]


def member(path,device,uid):
    def fingerprint():
        s=path.lstat()
        need(stat.S_ISREG(s.st_mode) and s.st_dev==device and s.st_uid==uid and
             s.st_nlink==1 and not s.st_mode&0o022,'output member')
        return [device,s.st_ino,s.st_ctime_ns,s.st_size]
    start=fingerprint()
    data=read(path)
    need(start==fingerprint(),'output changed')
    return dict(identity=start,sha256=digest(data))


def inspect(root,origin,*,downloaded):
    folder=root/'report'
    device,ino=origin
    st=folder.lstat()
    owner=st.st_uid
    need(directory(folder,root.stat().st_dev,owner)==[device,ino],'report directory changed')
    expected={'pip_report.json'}
    if downloaded:expected.add('downloads')
    need({f.name for f in folder.iterdir()}==expected,'report inventory')
    result={'report':member(folder/'pip_report.json',device,owner)}
    if downloaded:
        dest=folder/'downloads'
        result['directory']=directory(dest,device,owner)
        url,_,sha=pinned(False)
        pins={NAME:digest(build()),url.rsplit('/',1)[1]:sha}
        need({f.name for f in dest.iterdir()}==set(pins),'download inventory')
        files={k:member(dest/k,device,owner) for k in pins}
        need({k:v['sha256'] for k,v in files.items()}==pins,'download digest')
        result['files']=files
    return result


def verify(root,volume):
    data=volume['cold_outputs']
    need(data['schedule']==volume['cold_schedule_sha256'] and data['cell']==volume['execution_id'],
         'output binding')
    records=volume['records']
    for i,(stage,key) in enumerate([('dependency_resolution','resolution'),('dependency_acquisition','acquisition')]):
        if key not in data:
            need(i==1 and 'files' not in data['snapshot'],'output phase')
            continue
        receipt=records[4+i]
        need(receipt['stage']==stage and receipt['removed'] is True
             and receipt['execution_id']==data[key],'output execution')
    current=inspect(root,volume['directories']['report'],downloaded='acquisition' in data)
    need(current==data['snapshot'],'output drift')
    return current


def capture(root,volume,row,proxy_ip):
    """Call after container removal, before the post-stage disk check."""
    from cold_review import check_client
    from cold_parser import parse
    origin=volume['directories']['report']
    first=row['stage']=='dependency_resolution'
    need(first or row['stage']=='dependency_acquisition','output stage')
    need(len(volume['records'])==(5 if first else 6) and row['removed'] is True
         and row['joined_cell']==volume['execution_id'] and row['execution_id']==volume['records'][-1]['execution_id']
         and row['stage']==volume['records'][-1]['stage'] and volume['records'][-1]['removed'] is True,
         'output stage binding')
    snap=inspect(root,origin,downloaded=not first)
    if first:
        need('cold_outputs' not in volume and row['report_directory']==origin,'stale resolution')
        raw=report_guard.collect(root/'report',row,identity(),row['python_version'])
        need(digest(raw)==snap['report']['sha256'],'resolution changed')
        check_client(row['report'],row['python_version'])
        row['frozen_dependencies']=parse(raw,proxy_ip)
        data=dict(schedule=volume['cold_schedule_sha256'],cell=row['joined_cell'],
                  resolution=row['execution_id'],snapshot=snap)
    else:
        old=volume['cold_outputs']
        need('acquisition' not in old and old['snapshot']=={'report':snap['report']},'resolution replaced')
        data=dict(old,acquisition=row['execution_id'],snapshot=snap)
    verify(root,dict(volume,cold_outputs=data))
    volume['cold_outputs']=data


def reconcile(root,volume,cell,expected):
    """Re-read bytes after removal. Caller still owes independent runtime and shutdown proof."""
    import base64
    from cold_runner import assess
    from cold_sidecar import manifest
    from request_window import canonical
    snap=verify(root,volume)
    data=volume['cold_outputs']
    need(cell['synthetic'] is True and cell['production_eligible'] is False and cell['proxy_removed'] is True
         and all(cell[k]==expected[k] for k in ('commit','run_id','attempt','image','fingerprint','proxy_ip'))
         and cell['cell_id']==data['cell']==expected['cell_id'],'handoff baseline')
    bindings=cell['cold_manifest']['bindings']
    need(cell['cold_manifest']==manifest(data['cell'],bindings) and
         [b['execution_id'] for b in bindings]==[data['resolution'],data['acquisition']]
         and all(b['run_id']==expected['run_id'] and b['python_version']==expected['python_version']
                 for b in bindings),'handoff bindings')
    for r,b in zip(cell['records'],bindings,strict=True):
        need(r['removed'] is True and all(r[k]==v for k,v in b.items()) and
             all(r[k]==expected[k] for k in ('commit','attempt','image','fingerprint')),
             'handoff stage')
    for name in ['pip_report.json',*('downloads/'+k for k in snap['files'])]:
        need(read(root/'report'/name)==base64.b64decode(cell['evidence']['report/'+name],validate=True),
             'artifact differs from volume')
    checked=dict(cell)
    assess(checked)
    need(verify(root,volume)==snap,'post-review drift')
    return dict(schedule=data['schedule'],outputs=digest(canonical(data)),
                selection=checked['review']['selected'],cache=checked['cache_review'],
                production_eligible=False)
