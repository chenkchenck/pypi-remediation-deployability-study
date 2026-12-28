"""Closed consumer -> bridge -> fixture. Not a generic wheel validator."""
from pathlib import Path
import base64,io,json,time,zipfile,re
from dependency_chain import TARGET,PINS,sha
from report_guard import check,unique
from runtime26 import cmd


def audit(tree,wheels,version):
    pins={'consumer-1-py3-none-any.whl':TARGET,**PINS}
    check(set(wheels)==set(pins),'wheel inventory')
    files={name:base64.b64decode(data,validate=True) for name,data in tree['files'].items()}
    dirs=set()
    expected=set()
    for filename,pin in pins.items():
        wheel=wheels[filename]
        check(sha(wheel)==pin,'wheel bytes')
        name=filename.split('-')[0]
        meta=name+'-1.dist-info'
        dirs.add(meta)
        with zipfile.ZipFile(io.BytesIO(wheel)) as z:
            for path in (name+'.py',meta+'/METADATA',meta+'/WHEEL'):
                check(files.get(path)==z.read(path),'installed payload')
                expected.add(path)
        check(files.get(meta+'/INSTALLER')==b'pip\n' and files.get(meta+'/RECORD'),'pip metadata')
        expected.update([meta+'/INSTALLER',meta+'/RECORD'])
        if name=='consumer':
            check(files.get(meta+'/REQUESTED')==b'','direct request')
            direct=json.loads(files[meta+'/direct_url.json'],object_pairs_hook=unique)
            check(direct['url']=='file:///mnt/cache/'+filename and
                  direct['archive_info']['hashes']=={'sha256':pin} and
                  direct['archive_info'].get('hash','sha256='+pin)=='sha256='+pin,'direct source')
            expected.update([meta+'/REQUESTED',meta+'/direct_url.json'])
        pyc='__pycache__/'+name+'.cpython-'+version.replace('.','')+'.pyc'
        if pyc in files:
            dirs.add('__pycache__')
            expected.add(pyc)
    check(tree['dirs']==sorted(dirs) and set(files)==expected,'installed inventory')
    return {k:sha(v) for k,v in files.items()}


def capture(cell,root,row,phase,*,cold=False):
    check(cell['synthetic'] is True and cell['production_eligible'] is False
          and row['target_id']==cell['target_id'] and row['image']==cell['image'],'observer identity')
    program=Path(__file__).with_name('cold_site.py' if cold else 'site_probe.py').read_bytes()
    out=dict(phase=phase,execution_id=row['execution_id'],image=cell['image'],
             observer_sha256=sha(program),started=time.monotonic(),removed=False)
    cell.setdefault('site_observations',[]).append(out)
    cid=cmd('docker','create','--platform=linux/amd64','--network=none','--read-only','--ipc=none',
            '--user=65534:65534','--cap-drop=ALL','--security-opt=no-new-privileges',
            '--memory=128m','--memory-swap=128m','--pids-limit=8','--cpus=0.5',
            '--mount=type=bind,source='+str(root/'site')+',target=/evidence,readonly',
            cell['image'],'python','-I','-S','-B','-c',program.decode())
    out['container']=cid
    try:
        check(re.fullmatch('[0-9a-f]{64}',cid),'observer cid')
        info,=json.loads(cmd('docker','inspect',cid))
        host=info['HostConfig']
        m,=info['Mounts']
        out.update(image_id=info['Image'],mount=m,user=info['Config']['User'],
                   limits={k:host[k] for k in ('NetworkMode','ReadonlyRootfs','IpcMode','CapDrop',
                           'SecurityOpt','Memory','MemorySwap','PidsLimit','NanoCpus','Privileged')})
        check(not host['CapAdd'] and not host['Devices'] and
              info['Config']['Cmd']==['python','-I','-S','-B','-c',program.decode()]
              and not info['Config']['Entrypoint'],'observer command')
        check(m['Type']=='bind' and m['Source']==str(root/'site') and m['Destination']=='/evidence'
              and m['RW'] is False and out['user']=='65534:65534' and
              info['Config']['Image']==cell['image'] and out['limits']==dict(NetworkMode='none',
              ReadonlyRootfs=True,IpcMode='none',CapDrop=['ALL'],SecurityOpt=['no-new-privileges'],
              Memory=134217728,MemorySwap=134217728,PidsLimit=8,NanoCpus=500000000,Privileged=False),
              'observer isolation')
        raw=cmd('docker','start','-a',cid)
        state=out['state']=json.loads(cmd('docker','inspect',cid))[0]['State']
        check(state['Status']=='exited' and state['ExitCode']==0 and state['OOMKilled'] is False
              and not state['Error'] and not state['Pid'],'observer exit')
        out['tree']=json.loads(raw,object_pairs_hook=unique)
    finally:
        cmd('docker','rm','-f',cid)
        check(not cmd('docker','ps','-aq','--no-trunc','--filter','id='+cid),'observer cleanup')
        out.update(removed=True,finished=time.monotonic())
    if phase=='before':
        check(out['tree']==dict(files={},dirs=[]),'site not empty')
    elif cold:
        from cold_install import check_tree
        check_tree(cell,out['tree'])
        check(out['image_id']==row['image_id'],'observer image')
        if phase=='imported':
            check(out['tree']==cell['site_observations'][1]['tree'],'site changed after install')
    else:
        payloads=cell['cache_before_install']['payloads']
        wheels={k:base64.b64decode(payloads['files/'+k],validate=True) for k in PINS}
        wheels[cell['target']['artifact_filename']]=base64.b64decode(cell['target_b64'],validate=True)
        out['hashes']=audit(out['tree'],wheels,row['python_version'])
        check(out['image_id']==row['image_id'],'observer image')
        if phase=='imported':
            check(out['tree']==cell['site_observations'][1]['tree'],'site changed after install')
