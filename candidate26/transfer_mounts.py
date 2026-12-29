"""Additional synthetic handoff checks. Does not replace either container's normal admission."""
from pathlib import Path
from request_window import require


def layout(root):
    root=Path(root)
    require(root.is_absolute() and root.resolve(strict=True)==root and root.is_dir(),'volume root')
    base=root/'handoff'
    paths=[base,base/'requests',base/'responses',base/'control']
    identities=set()
    for path in paths:
        require(path.resolve(strict=True)==path and path.is_dir()
                and path.stat().st_dev==root.stat().st_dev and not path.is_mount(),'handoff directory')
        identities.add(path.stat().st_ino)
    require(len(identities)==4,'aliased directories')
    return paths[1:]


def contract(root,role):
    require(role in ('private','upstream','target'),'handoff role')
    q,p,control=layout(root)
    if role=='target':return {}
    send,receive=(q,p) if role=='private' else (p,q)
    return {'/transfer/control':(control,False),'/transfer/out':(send,True),'/transfer/in':(receive,False)}


def binds(root,role):
    return [str(path)+':'+dest+(':rw' if rw else ':ro')
            for dest,(path,rw) in contract(root,role).items()]


def check(root,role,info):
    expected=contract(root,role)
    base=Path(root)/'handoff'
    seen=set()
    for m in info['Mounts']:
        dest=m['Destination']
        src=Path(m['Source'])
        require(m['Type']=='bind' and m['Propagation']=='rprivate' and src.is_absolute()
                and src.resolve(strict=True)==src and str(src)==m['Source'],'source')
        d=Path(dest)
        require(d.is_absolute() and str(d)==dest and '..' not in d.parts
                and dest not in seen,'destination')
        seen.add(dest)
        if dest in expected:
            path,rw=expected[dest]
            require(src==path and m['RW'] is rw,'handoff direction')
        else:
            require(d!=Path('/') and not d.is_relative_to('/transfer')
                    and not src.is_relative_to(base) and not base.is_relative_to(src),'exposed handoff')
    require(expected.keys()<=seen,'missing handoff')
    return binds(root,role)


def target_admission(root,info):
    """On a dedicated cell volume reject nested bind mounts, even same-device aliases."""
    import os,re
    if not os.path.lexists(root/'handoff'):
        return
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        path=Path(re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),line.split()[4]))
        require(root not in path.parents,'nested mount')
    check(root,'target',info)


def provision(root,uid_map):
    """Fresh, host-owned cell. Grant only the two peers' uid access to mailbox contents."""
    import os,subprocess
    require(root.is_absolute() and root.resolve(strict=True)==root and root.stat().st_uid==os.getuid()
            and not root.stat().st_mode & 0o022,'host-owned cell')
    base=root/'handoff'
    mapped,=[start+65534-first for first,start,count in uid_map if first<=65534<first+count]
    require(0<mapped<4294967295 and mapped!=os.getuid(),"peer mapping")
    base.mkdir(mode=0o700)
    for name in ('requests','responses','control'):
        path=base/name
        path.mkdir(mode=0o700)
        if name=='control':
            path.chmod(0o755)
        else:
            subprocess.run(['setfacl','-m',f'u:{mapped}:rwx,d:u::rwx,d:u:{os.getuid()}:r--,d:g::---,d:o::---',str(path)],check=True)
    return layout(root)
