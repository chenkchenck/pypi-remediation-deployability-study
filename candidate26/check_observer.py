"""Unprivileged compiler-only diagnostic after a failed observer. No attachment."""
import os,resource,subprocess,platform,json
from pathlib import Path
from observe_fixture import inspect,layout,program
if __name__=='__main__':
    if os.getuid()==0:raise RuntimeError('unprivileged only')
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    raw=Path('/sys/kernel/btf/vmlinux').read_bytes()
    out=dict(run=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],
             commit=os.environ['GITHUB_SHA'],kernel=platform.release(),btf=inspect(raw),
             scope='compile-only',production_eligible=False,checks={})
    programs={'constant':'BEGIN { printf("control"); }',
              'fields':'BEGIN { printf("%llu", sizeof(struct mem_cgroup)); }',
              'timer':'interval:s:1 { exit(); }',
              'fixture':program(12345,*layout(raw))}
    for label,code in programs.items():
        result=subprocess.run(['/usr/bin/bpftrace','-d','-e',code],capture_output=True,timeout=20)
        out['checks'][label]=dict(rc=result.returncode,output_bytes=len(result.stdout),
                                 errors=result.stderr.decode(errors='replace')[:3000])
        if result.returncode<0:break
    Path('compiler.json').write_text(json.dumps(out,indent=2))
    if any(x['rc']!=0 for x in out['checks'].values()):raise RuntimeError('compiler diagnostic incomplete')
