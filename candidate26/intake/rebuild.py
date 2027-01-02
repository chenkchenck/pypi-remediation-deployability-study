"""Compile and compare only. No BPF attachment or execution of archived code."""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
BTF=Path('/sys/kernel/btf/vmlinux')
CALLBACKS=('pids_current_read','pids_css_free','mem_cgroup_css_offline','mem_cgroup_css_free')
SOURCE='e8a5f5ceb2fb0c03ecf64b80540f7bcb0395aafef1751787c530359318c18200'
DUMP='1bfdcb6c2c123f4bf0205e49d4f31ebae20778e097987145172baeb02c083b34'
HEADER='c50fe178350cec5491b8f5ba9dc95d8eaa880ef9132c8f9936464c2e6ee8d366'


def require(ok,reason):
    if not ok:
        raise ValueError(reason)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def local_types():
    """Separate libbpf lookup, without trusting the observer's BTF decoder."""
    lib=C.CDLL('libbpf.so.1')
    def method(name,result,*args):
        f=getattr(lib,name)
        f.restype=result
        f.argtypes=args
        return f
    parse=method('btf__parse_raw',C.c_void_p,C.c_char_p,C.c_void_p)
    lookup=method('btf__find_by_name_kind',C.c_int,C.c_void_p,C.c_char_p,C.c_uint)
    error=method('libbpf_get_error',C.c_long,C.c_void_p)
    release=method('btf__free',None,C.c_void_p)
    handle=parse(bytes(BTF),None)
    require(handle and not error(handle),'kernel types')
    try:
        ids={name:lookup(handle,name.encode(),12) for name in CALLBACKS}
        require(len(set(ids.values()))==4 and min(ids.values())>0,'libbpf callbacks')
        return dict(sha256=sha(BTF),targets=ids)
    finally:
        release(handle)


def bind(meta,lookup,links):
    btf=meta['abi']['btf']
    ids=lookup['targets']
    require(lookup['sha256']==btf['sha256'] and set(ids)==set(CALLBACKS)
            and all(type(x) is int and x>0 for x in ids.values())
            and ids==btf['observer_targets'] and len(set(ids.values()))==4,'kernel target inventory')
    require(len(links)==4 and {row[3] for row in links}==set(ids.values()),'attached targets')
    return {k:next(row for row in links if row[3]==n) for k,n in ids.items()}


def rebuild(folder,controls):
    require(os.getuid()!=0 and sha(ROOT/'type_dump.c')==DUMP and
            sha(ROOT/'teardown.bpf.c')==SOURCE,'fixed sources')
    local=local_types()
    results=[]
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        def run(*args):
            return subprocess.check_output(args,cwd=root,timeout=15,
                    env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        run('gcc','-Wall','-Werror',ROOT/'type_dump.c','-l:libbpf.so.1','-o','dump')
        (root/'types.h').write_bytes(run('./dump'))
        require(sha(root/'types.h')==HEADER,'layout drift')
        (root/'teardown.bpf.c').write_bytes((ROOT/'teardown.bpf.c').read_bytes())
        compiler=run('clang','--version').decode().splitlines()[0]
        for control in controls:
            v=control['version']
            lookup=json.loads((folder/('synthetic-dual-'+v)/'kernel-targets.json').read_bytes())
            same=lookup['sha256']==local['sha256']
            require(not same or lookup==local,'cross-host targets')
            for item in control['observations']:
                pid,leaf=item['host_reader'],item['leaf']
                require(type(pid) is type(leaf) is int and 1<pid<2**22 and 0<leaf<2**64,'fixture identity')
                run('clang','-O2','-g','-fdebug-compilation-dir=.',f'-fdebug-prefix-map={root}=.',
                    '-target','bpfel','-Wno-unknown-attributes','-Wno-visibility','-I.',
                    f'-DHOST_READER={pid}ULL',f'-DFIXTURE_ID={leaf}ULL','-c','teardown.bpf.c','-o','fixture.o')
                digest=sha(root/'fixture.o')
                require(item['header']==HEADER and item['compiler']==compiler and digest==item['object_sha256'],
                        'observer rebuild '+v+' '+item['stage'])
                results.append(dict(version=v,stage=item['stage'],execution=item['execution'],
                                    sha256=digest,identical_kernel=same))
    require(len(results)==30,'observer coverage')
    return dict(local=local,header=HEADER,source=SOURCE,compiler=compiler,objects=results,
                scope='synthetic',independent_host_authority=False,terminal='INCONCLUSIVE')


if __name__=='__main__':
    require(sys.argv[1:]==['inventory'] and os.getuid()!=0 and os.environ['GITHUB_JOB']=='trial','scope')
    with (Path(os.environ['RUNNER_TEMP'])/'dual/kernel-targets.json').open('x') as stream:
        json.dump(local_types(),stream,sort_keys=True)
