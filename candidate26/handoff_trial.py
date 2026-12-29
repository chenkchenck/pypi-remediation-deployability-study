"""Run only with a locally compiled static probe image. Never a production runner."""
import json,subprocess,tempfile,sys,re
from pathlib import Path
from transfer_mounts import binds,check,provision,target_admission
from request_window import require


def docker(*args):
    return subprocess.check_output(['docker',*args],text=True,timeout=30).strip()


def run(image):
    require(re.fullmatch('sha256:[0-9a-f]{64}',image),'image')
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp).resolve()
        daemon,=[path.parent for path in Path("/proc").glob("[0-9]*/comm") if path.read_text().strip()=="dockerd"]
        uid_map=[list(map(int,row.split())) for row in (daemon/"uid_map").read_text().splitlines()]
        print(json.dumps(dict(daemon=str(daemon),uid_map=uid_map)),flush=True)
        q,p,control=provision(root,uid_map)
        context=control/'context'
        context.write_text('synthetic-active')
        context.chmod(0o444)
        ids={}
        try:
            for role in ('private','upstream','target'):
                cid=docker('create','--pull=never','--network=none','--read-only','--ipc=none',
                    '--cap-drop=ALL','--security-opt=no-new-privileges','--user=65534:65534',
                    '--pids-limit=32','--memory=64m','--memory-swap=64m','--cpus=1',
                    *['--volume='+m for m in binds(root,role)],image,'/probe',role)
                ids[role]=cid
                info,=json.loads(docker('inspect',cid))
                h=info['HostConfig']
                require(info['Id']==cid and info['Image']==image and h['NetworkMode']=='none'
                    and h['ReadonlyRootfs'] and not h['Privileged'] and h['CapDrop']==['ALL']
                    and not h['CapAdd'] and 'no-new-privileges' in h['SecurityOpt']
                    and info['Config']['User']=='65534:65534','isolation')
                check(root,role,info)
                if role=='target':target_admission(root,info)
                print(json.dumps(dict(role=role,id=cid,image=image,mounts=info['Mounts'],
                    network=h['NetworkMode'],user=info['Config']['User'],readonly=h['ReadonlyRootfs'],
                    dropped=h['CapDrop'],security=h['SecurityOpt'])),flush=True)
            docker('start',*ids.values())
            for role,cid in ids.items():
                code=docker('wait',cid)
                state,=json.loads(docker('inspect',cid))
                print(json.dumps(dict(role=role,log=docker('logs',cid),state=state['State'])),flush=True)
                require(code=='0' and not state['State']['OOMKilled'],'probe failed')
            require(all({f.name for f in path.iterdir()}=={'probe'} for path in (q,p)),'peer inventory')
        finally:
            errors=[]
            for cid in ids.values():
                try:require(docker('rm','-f',cid)==cid,'removal')
                except Exception as e:errors.append(str(e))
            require(not errors and not set(ids.values()).intersection(docker('ps','-aq','--no-trunc').splitlines()),'cleanup')
            print(json.dumps(dict(removed=list(ids.values()))))


if __name__=='__main__':run(sys.argv[1])
