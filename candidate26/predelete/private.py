"""Disposable synthetic child manager. No production entry point."""
import hashlib,json,os,re,shutil,stat,subprocess as sp,time,tomllib
from pathlib import Path
from backend import flags
from ancestry import expected_cases,verify_windows
from peer import observe_peer
from journal import digest,persist
from snapshot import need

BIN='/usr/bin/containerd'
OPT='io.containerd.internal.v1.opt'
VER='io.containerd.image-verifier.v1.bindir'
SHIM='io.containerd.shim.v1.manager'
SERVER='io.containerd.server.v1.'
OFF=['io.containerd.grpc.v1.cri','io.containerd.cri.v1.images','io.containerd.cri.v1.runtime','io.containerd.nri.v1.nri']

def command(args):
    return hashlib.sha256(b''.join(os.fsencode(x)+b'\0' for x in args)).hexdigest()

def bundle(base,cid):
    return base/'s/io.containerd.runtime.v2.task'/base.name/cid

def cleanup_pin(base,cid):
    return command(['/usr/bin/containerd-shim-runc-v2','-namespace',base.name,'-address',base/'containerd.sock',
                    '-publish-binary',BIN,'-id',cid,'-bundle',bundle(base,cid),'delete'])

def imports():
    for p in map(Path,['/etc','/etc/containerd','/etc/containerd/conf.d']):
        try:s=p.lstat()
        except FileNotFoundError:return
        need(stat.S_ISDIR(s.st_mode) and not s.st_mode&0o022 and s.st_uid==0,'unsafe import path')
    need(not list(p.iterdir()),'import directory not empty')

def config(base,default):
    v=default['version']
    need(v in (3,4),'unsupported schema')
    sections={'version':v,'root':str(base/'r'),'state':str(base/'s'),'temp':str(base/'t'),
              'imports':[],'disabled_plugins':OFF}
    text=''.join(f'{k} = {val!r}\n' for k,val in sections.items())
    for kind,suffix in [('grpc',''),('ttrpc','.ttrpc')]:
        section=f"plugins.'{SERVER}{kind}'" if v==4 else kind
        text+=f"[{section}]\naddress = '{base}/containerd.sock{suffix}'\n"
    for plugin,key,sub in [(OPT,'path','opt'),(VER,'bin_dir','verify'),(SHIM,'socket_dir','shim')]:
        if key in default['plugins'].get(plugin,{}):
            text+=f"[plugins.'{plugin}']\n{key} = '{base}/{sub}'\n"
    return text

def check(base,default,d):
    want=tomllib.loads(config(base,default))
    for k in ('root','state','temp','version'):need(d[k]==want[k],'manager path/schema')
    need(d.get('imports',[]) in ([],['/etc/containerd/conf.d/*.toml']) and
         set(d['disabled_plugins'])==set(OFF) and not d.get('proxy_plugins')
         and not d.get('plugin_dir') and not d.get('required_plugins'),'config sources')
    plugins=d['plugins']
    need(set(plugins)<=set(default['plugins']) and not set(plugins)&set(OFF),'plugin drift')
    for name,values in want.get('plugins',{}).items():
        need(all(plugins[name][k]==v for k,v in values.items()),'plugin paths')
    if d['version']==4:
        need(not any(k in d for k in ('grpc','ttrpc','metrics')) and 'address' not in d.get('debug',{}),'mixed endpoints')
        endpoints={k[len(SERVER):]:p['address'] for k,p in plugins.items() if k.startswith(SERVER)}
    else:
        endpoints={k:d[k]['address'] for k in ('grpc','ttrpc','metrics','debug')}
        endpoints['grpc-tcp']=d['grpc'].get('tcp_address','')
    need(endpoints==dict(grpc=str(base/'containerd.sock'),ttrpc=str(base/'containerd.sock.ttrpc'),
                         metrics='',debug='',**{'grpc-tcp':''}),'manager endpoints')
    for p in plugins.values():
        for key,value in p.items():
            if isinstance(value,str) and value.startswith('/'):
                need(Path(value).is_relative_to(base) and '..' not in Path(value).parts,'external plugin path')
    need(d.get('stream_processors',{})==default.get('stream_processors',{}) and
         all(p['path']=='ctd-decoder' and all(x.endswith('+encrypted') for x in p['accepts'])
             for p in d.get('stream_processors',{}).values()),'external processor')

def clean(base,disk):
    roots=[os.fsencode(x) for x in (base,disk)]
    for f in ('/proc/net/unix','/proc/self/mountinfo'):
        data=Path(f).read_bytes()
        need(not any(x in data for x in roots),'socket/mount remains')
    from lineage import relation
    ancestors=set()
    pid=os.getpid()
    while pid>1:
        ancestors.add(str(pid))
        pid,_=relation(Path('/proc',str(pid)))
    for proc in Path('/proc').glob('[0-9]*'):
        if proc.name in ancestors:continue
        try:
            data=(proc/'cmdline').read_bytes()
            if data:
                need(not any(x in data for x in roots) and os.fsencode(base.name) not in data.split(b'\0'),'process remains')
        except (ProcessLookupError,FileNotFoundError):continue

def supervise(base,disk,exercise,mode='--anchored-disk'):
    out=base/'out'
    need(base!=disk and os.geteuid()==0,'scope')
    for path in (base,disk):
        s=path.lstat()
        need(re.fullmatch('/var/tmp/stage2[A-Za-z0-9]{8}',str(path)) and path.resolve()==path and
             s.st_uid==0 and s.st_mode==stat.S_IFDIR|0o700,'unsafe root')
    need(shutil.disk_usage(base).free>12*1024**3,'disk reserve')
    pins={}
    for name in (BIN,'/usr/bin/dockerd','/usr/bin/containerd-shim-runc-v2','/usr/bin/runc','/usr/bin/docker'):
        path=Path(name)
        s=path.lstat()
        need(path.resolve()==path and stat.S_ISREG(s.st_mode) and not s.st_mode&0o022 and s.st_uid==0,'binary')
        pins[name]=digest(path)
    imports()
    version=sp.check_output([BIN,'--version'],text=True,timeout=5)
    default=tomllib.loads(sp.check_output([BIN,'config','default'],text=True,timeout=5))
    cfg=base/'manager.toml'
    cfg.write_text(config(base,default))
    args=[BIN,'--config',str(cfg)]
    effective=sp.check_output(args+['config','dump'],text=True,timeout=5)
    check(base,default,tomllib.loads(effective))
    imports()
    (out/'effective.toml').write_text(effective)
    (out/'manager.toml').write_bytes(cfg.read_bytes())
    persist(out/'supervisor',dict(version=version,pins=pins,args=args))
    for sub in ('t','verify','shim'):(base/sub).mkdir(mode=0o700)
    expected=dict(exe=BIN,sha=pins[BIN],argv_sha=command(args))
    trace={}
    child=sp.Popen(args,stdout=(out/'manager.log').open('xb'),stderr=sp.STDOUT)
    try:
        for _ in range(100):
            need(child.poll() is None,'manager exited')
            if (base/'containerd.sock').exists() and (base/'containerd.sock.ttrpc').exists():break
            time.sleep(.05)
        else:raise TimeoutError('manager sockets')
        run_checked(base,child,expected,trace,exercise,mode)
    finally:
        child.terminate()
        try:rc=child.wait(timeout=10)
        except sp.TimeoutExpired:
            child.kill()
            rc=child.wait(timeout=3)
        persist(out/'peer',trace)
        need(rc==0,'manager exit')
        clean(base,disk)
        persist(out/'manager-shutdown',dict(status=rc,clean=True))


def run_checked(base,child,expected,trace,exercise,mode='--anchored-disk'):
    """The outer watch must have closed before accepting any case set."""
    cases=expected_cases(mode)
    with observe_peer(base,child,expected,0,0,trace) as barrier:
        imports()
        retained=exercise(flags(base),child,expected,barrier)
    need(list(retained)==list(cases),'incomplete exercise')
    rows=[json.loads(retained[case]) for case in cases]
    persist(base/'out'/'windows',verify_windows(trace,rows,mode))
