"""Prepare the private proxy in a disposable tree. Never execute an artifact."""
import os,stat,tempfile
from pathlib import Path
from request_window import require,canonical
from index_evidence import digest
from transfer_mounts import provision
from transfer_host import Windows

# Engineering pin only. Also checked against the prior frozen 3.12 bridge capture.
PIN='1fe38fa4720efa854be82456ecd2c11b3b8ce29bbdf3c976d0b229f8104702c6'
FILES=tuple(sorted([k+'.py' for k in (
    'isolated_transfer','cold_review','cold_target','cold_sidecar','cold_control','onefile',
    'request_window','cache_admission','index_evidence','stage2_framework/__init__',
    'stage2_framework/layer_b_proxy','stage2_framework/proxy_audit')]))


def build():
    """Unprivileged engineering build from the verified fixed release plus reviewed local overlay."""
    import shutil
    from rehearsal import extract,verify
    from isolated_transfer import install_private
    with tempfile.TemporaryDirectory() as folder:
        release=Path(folder)/'release'
        extract(release)
        verify(release)
        work=Path(folder)/'overlay'
        shutil.copytree(release/'package/src',work)
        install_private(work)
        result={k:(work/k).read_bytes() for k in FILES}
        verify(release)
        return result


def manifest(blobs):
    require(sorted(blobs)==list(FILES),'source inventory')
    return {k:[len(blobs[k]),digest(blobs[k])] for k in FILES}


def materialize(src,blobs,pin):
    require(digest(canonical(manifest(blobs)))==pin,'source pin')
    src.mkdir(mode=0o700)
    (src/'stage2_framework').mkdir(mode=0o700)
    for k in FILES:
        with (src/k).open('xb') as f:
            f.write(blobs[k])
            f.flush()
            os.fchmod(f.fileno(),0o444)
            os.fsync(f.fileno())
    (src/'stage2_framework').chmod(0o555)
    src.chmod(0o555)
    return verify_tree(src,pin)


def verify_tree(src,pin):
    require(src.is_absolute() and src.resolve(strict=True)==src,'source root')
    blobs={}
    for base in (src,src/'stage2_framework'):
        s=base.lstat()
        require(stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode)==0o555
                and s.st_uid==os.geteuid() and s.st_dev==src.parent.stat().st_dev,'source directory')
        for p in base.iterdir():
            if p==src/'stage2_framework':continue
            name=p.relative_to(src).as_posix()
            require(name in FILES,'source member')
            with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
                a=os.fstat(f.fileno())
                require(stat.S_ISREG(a.st_mode) and stat.S_IMODE(a.st_mode)==0o444 and a.st_nlink==1
                        and a.st_dev==s.st_dev and a.st_uid==s.st_uid and a.st_size<=262144,'source metadata')
                blobs[name]=f.read(262145)
                require(a.st_size==len(blobs[name]) and a.st_ctime_ns==os.fstat(f.fileno()).st_ctime_ns,
                        'source changed')
    inventory=manifest(blobs)
    require(digest(canonical(inventory))==pin,'source pin')
    return inventory


def prepare(root,schedule,blobs):
    require(os.geteuid()==0 and schedule.cursor==4 and schedule.volume['prefix_attempt']==
            dict(status='retired',schedule=schedule.pin),'source admission')
    src=root/'src'
    schedule.volume['private_sources']=materialize(src,blobs,PIN)
    cache=root/'proxy'
    cache.mkdir(mode=0o755)
    cache.chmod(0o755)
    for folder in (cache/'simple',cache/'files',root/'audit'):
        folder.mkdir(mode=0o700)
        os.chown(folder,65534,65534)
    provision(root,[(0,0,65536)])
    return src,Windows(root,schedule.doc)
