"""Synthetic-only offline completion. Do not load third-party modules."""
import base64,csv,hashlib,io,json,uuid,zipfile
from pathlib import Path
from request_window import require,unique
from onefile import pinned
import cold_target,cold_cache,cold_prefix
from rehearsal import stages


def payloads(cell):
    url,size,pin=pinned(False)
    wheel=base64.b64decode(cell['evidence']['report/downloads/'+url.split('/')[-1]],validate=True)
    require(len(wheel)==size and hashlib.sha256(wheel).hexdigest()==pin,'dependency identity')
    expected={}
    for data,root,info in ((cold_target.build(),'consumer.py','consumer-1.dist-info/'),
                           (wheel,'packaging/','packaging-24.2.dist-info/')):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for name in z.namelist():
                require(name not in expected and '..' not in name.split('/') and
                        (name.startswith(info) or name==root or
                         (root=='packaging/' and name.startswith(root) and
                          (name.endswith('.py') or name=='packaging/py.typed'))),'wheel scope')
                if name!=info+'RECORD':expected[name]=z.read(name)
    return expected


def check_tree(cell,tree):
    expected=payloads(cell)
    actual={k:base64.b64decode(v,validate=True) for k,v in tree['files'].items()}
    for name,value in expected.items():
        require(actual.get(name)==value,'installed bytes')
    allowed=set(expected)
    for prefix in ('consumer-1.dist-info/','packaging-24.2.dist-info/'):
        require(actual.get(prefix+'INSTALLER')==b'pip\n' and actual.get(prefix+'RECORD'),'install metadata')
        allowed.update([prefix+'INSTALLER',prefix+'RECORD'])
    meta='consumer-1.dist-info/'
    direct=json.loads(actual[meta+'direct_url.json'],object_pairs_hook=unique)
    require(direct['url']=='file:///mnt/cache/'+cold_target.NAME and
            direct['archive_info']['hashes']=={'sha256':cold_target.identity()['artifact_sha256']}
            and actual[meta+'REQUESTED']==b'','direct identity')
    allowed.update([meta+'direct_url.json',meta+'REQUESTED'])
    tag=cell['key'][1].replace('.','')
    pyc={str(Path(p).parent/'__pycache__'/(Path(p).stem+'.cpython-'+tag+'.pyc'))
         for p in expected if p.endswith('.py')}
    require(set(actual)-allowed<=pyc,'unexpected installed path')
    dirs={str(d) for k in actual for d in Path(k).parents if str(d)!='.'}
    require(sorted(tree['dirs'])==sorted(dirs),'site directories')
    paths=[r[0] for r in csv.reader(io.StringIO(actual[meta+'RECORD'].decode()))]
    require(len(paths)==len(set(paths)) and 'consumer.py' in paths and
            all(p in actual and (p.startswith(meta) or p in ('consumer.py',
                '__pycache__/consumer.cpython-'+tag+'.pyc')) for p in paths),'import scope')


def run(cell,root):
    from cell26 import execute
    from installed_chain import capture
    require(cell['proxy_removed'] is True and cell['synthetic'] is True and
            cell['production_eligible'] is False and len(cell['records'])==7,'offline admission')
    payloads(cell)
    plan=cold_prefix.commands(cell['key'][1],tail=True)
    cell['target_id']=cell['key'][0]
    for stage in stages[6:]:
        cold_target.verify_input(root)
        cold_cache.verify_offline(root/'offline',cell['offline_handoff'])
        row=dict(cold_prefix.spec(cell,root,stage,plan[stage]),execution_id=uuid.uuid4().hex)
        cell['records'].append(row)
        if stage==stages[6]:capture(cell,root,row,'before',cold=True)
        execute(root,row,row['launch'],'none',lifetime_image=row['image']).check_returncode()
        from stage_review import check_cold_transition
        check_cold_transition(row)
        cold_cache.verify_offline(root/'offline',cell['offline_handoff'])
        if stage!=stages[8]:
            capture(cell,root,row,'installed' if stage==stages[6] else 'imported',cold=True)


def review(cell):
    from offline_snapshot import review_binds
    rows=cell['records']
    require(len(rows)==10 and len({r['execution_id'] for r in rows})==10 and
            [r['stage'] for r in rows[:6]+rows[7:]]==stages and rows[6]['stage']=='offline_byte_probe'
            and cell['target_id']==cell['key'][0],'nine stage binding')
    root=Path(rows[6]['cache_sources']['/mnt/offline_cache']).parent
    plan=cold_prefix.commands(cell['key'][1],tail=True)
    for stage,row in zip(stages[6:],rows[7:],strict=True):
        expected=cold_prefix.spec(cell,root,stage,plan[stage])
        require(all(row[k]==v for k,v in expected.items()) and row['created_payload']==plan[stage][1:]
                and row['runtime_contract']['NetworkMode']=='none' and
                row['created_environment']['role']=='offline' and
                row['created_environment']['image_id']==row['image_id'] and
                row['quota_device']==cell['loop'],'offline binding')
        review_binds(row,row['mounts'],root,row['cache_sources'])
    install,smoke,end=rows[7:]
    require(install['stdout'].splitlines()[:2]==[
        'VERIFIED_ARTIFACT_SHA256='+cold_target.identity()['artifact_sha256'],
        'INSTALLED_ARTIFACT_FILE='+cold_target.NAME],'install identity')
    require(smoke['stdout'].strip()=='IMPORT_SMOKE_MODULES=consumer','import mapping')
    require(end['stdout'].strip()=='evidence_archival_ready','archival stage')
    pre,post,after=cell['site_observations']
    pin=hashlib.sha256(Path(__file__).with_name('cold_site.py').read_bytes()).hexdigest()
    require(len({p['container'] for p in (pre,post,after)})==3,'observer reuse')
    for p,phase,row,left,right in [(pre,'before',install,6,7),(post,'installed',install,7,8),
                                   (after,'imported',smoke,8,9)]:
        m=p['mount']
        state=p['state']
        require(p['phase']==phase and p['execution_id']==row['execution_id'] and
                p['observer_sha256']==pin and p['image']==cell['image'] and p['image_id']==row['image_id']
                and p['removed'] is True and m['Source']==str(root/'site') and m['Type']=='bind'
                and m['Destination']=='/evidence' and m['RW'] is False and p['user']=='65534:65534'
                and state['Status']=='exited' and state['ExitCode']==0 and state['OOMKilled'] is False
                and not state['Error'] and not state['Pid'] and p['limits']==dict(NetworkMode='none',
                ReadonlyRootfs=True,IpcMode='none',CapDrop=['ALL'],SecurityOpt=['no-new-privileges'],
                Memory=134217728,MemorySwap=134217728,PidsLimit=8,NanoCpus=500000000,Privileged=False)
                and rows[left]['host_intervals']['end']<p['started']<p['finished']<
                rows[right]['host_intervals']['begin'],'observer scope')
    require(pre['tree']==dict(files={},dirs=[]) and post['tree']==after['tree'],'site drift')
    check_tree(cell,post['tree'])
