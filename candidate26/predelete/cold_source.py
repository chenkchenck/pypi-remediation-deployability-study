"""Prepare the private proxy in a disposable tree. Never execute an artifact."""
import os,stat,tempfile
from pathlib import Path
from request_window import require,canonical
from index_evidence import digest
from transfer_mounts import provision
from transfer_host import Windows

# Synthetic pair-clock overlay. Historical bridge captures keep their original pin.
PIN='4d6a33b1b982cd23b69dcd2eb189d3457e57198e7733c00173bf7fbcd1d0e864'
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


def review_sources(volume):
    from isolated_transfer import PAIR_SECONDS,STAGE_SECONDS,CONTROL_SECONDS
    from cell_window import SETUP_AND_CONTROL,STAGE
    require(STAGE_SECONDS==STAGE and CONTROL_SECONDS==SETUP_AND_CONTROL and
            PAIR_SECONDS==2*STAGE+SETUP_AND_CONTROL,'pair timing policy')
    inventory=volume.get('private_sources')
    require(type(inventory) is dict and set(inventory)==set(FILES) and
            digest(canonical(inventory))==PIN,'archived source pin')
    return dict(pin=PIN,stage_seconds=STAGE,pair_seconds=PAIR_SECONDS)


def prepare(root,schedule,blobs):
    require(os.geteuid()==0 and schedule.cursor==4 and schedule.volume['prefix_attempt']==
            dict(status='retired',schedule=schedule.pin),'source admission')
    src=root/'src'
    schedule.volume['private_sources']=materialize(src,blobs,PIN)
    review_sources(schedule.volume)
    cache=root/'proxy'
    cache.mkdir(mode=0o755)
    cache.chmod(0o755)
    for folder in (cache/'simple',cache/'files',root/'audit'):
        folder.mkdir(mode=0o700)
        os.chown(folder,65534,65534)
    provision(root,[(0,0,65536)])
    return src,Windows(root,schedule.doc)
