"""Run one constant-only cell on a disposable GitHub-hosted Linux runner."""
import os,json,subprocess as sp,sys,tempfile,re,signal
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parent)]
from hosted_egress import cmd,docker,bridge,nft,spec,observe,validate,TABLE,CONFIG,resolve_public,require
import stage_host,cold_source
from stage_replay import replay

def save(out,name,value):
    with (out/name).open('x') as f:json.dump(value,f,sort_keys=True)

def stage(root,out):
    with tempfile.TemporaryDirectory() as folder:
        stage=Path(folder)/'sources'
        pins=stage_host.stage(stage)
        blobs=cold_source.build()
        require(cold_source.digest(cold_source.canonical(cold_source.manifest(blobs)))==cold_source.PIN,'overlay pin')
        for path,raw in blobs.items():
            p=stage/'overlay'/path
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(raw)
            pins[str(p.relative_to(stage))]=cold_source.digest(raw)
        save(out,'pins',pins)
        cmd('sudo','-n','cp','-R',str(stage)+'/.',root)
        cmd('sudo','-n','chmod','700',root)
        cmd('sudo','-n','mkdir','-m700',root+'/out')

def fresh():
    p=cmd('sudo','-n','mktemp','-d','/var/tmp/stage2XXXXXXXX')
    require(re.fullmatch('/var/tmp/stage2[A-Za-z0-9]{8}',p),'workspace')
    return p

def run(out,root,disk,image,version):
    env={'S2_COLD_LATE':'1','PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':root,'TMPDIR':disk,
         'RUNNER_TEMP':root+'/out','FIXTURE_PYTHON':version}
    for k in ('GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT','GITHUB_JOB','GITHUB_SHA'):env[k]=os.environ[k]
    with (out/'host.log').open('xb') as log:
        sp.run(['sudo','-n','timeout','-k','15s','195s','env','-i',*[k+'='+v for k,v in env.items()],
                '/usr/bin/python3','-ISB',root+'/dual_trial.py',image,disk,'--cold-nine'],
               stdout=log,stderr=sp.STDOUT,check=True)

def cleanup(root,disk,out,image):
    cmd('sudo','-n','cp','-R',root+'/out/.',str(out))
    cmd('sudo','-n','chown','-R',f'{os.getuid()}:{os.getgid()}',str(out))
    cmd('/usr/bin/python3','-ISB',str(here/'cleanup_gate.py'),str(out),image,root,disk)
    cmd('sudo','-n','/usr/bin/python3','-ISB','-c',"""
import shutil,sys,re,os
for d in sys.argv[1:]:
    if not re.fullmatch('/var/tmp/stage2[A-Za-z0-9]{8}',d) or os.lstat(d).st_mode!=0o40700:raise ValueError('scope')
    shutil.rmtree(d)
""",root,disk)
    (out/'cleanup').write_text('cleaned\n')

def teardown(root,disk,out,image,net,snapshot):
    # On this disposable host keep the restrictive table until cleanup is proven.
    # An aborted controller must never relax egress for a surviving private daemon.
    try:
        cleanup(root,disk,out,image)
        require((out/'cleanup').read_bytes()==b'cleaned\n','missing cleanup proof')
    except BaseException:
        print('QUARANTINE: cleanup unconfirmed, retain restrictive policy until runner disposal',
              file=sys.stderr,flush=True)
        raise
    require(not docker('ps','-aq') and bridge([])['Id']==net and observe()==snapshot,'quarantine')
    table,=[o['table'] for o in snapshot['table']['nftables'] if 'table' in o]
    require(table['name']==TABLE and table['family']=='inet' and type(table['handle']) is int,'owned table')
    nft('delete','table','inet','handle',str(table['handle']))
    require(not any(x.get('table',{}).get('name')==TABLE for x in
                json.loads(nft('-j','list','tables'))['nftables']),'table remains')
    save(out,'policy-removed',table)

def main():
    e=os.environ
    require(e['S2_DISPOSABLE_HOST']=='github-hosted' and e['GITHUB_RUN_ATTEMPT']=='1' and
            e['GITHUB_JOB']=='trial' and e['GITHUB_EVENT_NAME']=='push' and
            e['GITHUB_REPOSITORY']=='chenkchenck/pypi-remediation-deployability-study'
            and e['GITHUB_REF']=='refs/heads/stage2-terminal-evidence-rc6' and os.getuid()!=0,'scope')
    out=Path(e['RUNNER_TEMP'])/'dual'
    out.mkdir(mode=0o700)
    version=e['FIXTURE_PYTHON']
    image=CONFIG[version]
    identity=dict(run_id=e['GITHUB_RUN_ID'],attempt='1',commit=e['GITHUB_SHA'],image=image,python_version=version)
    save(out,'identity',dict(identity,job='trial',production_eligible=False))
    ref=json.loads((here.parents[1]/'audit25/images.json').read_bytes())[version]
    docker('pull','--platform=linux/amd64',ref,timeout=65)
    info,=json.loads(docker('image','inspect',ref))
    require(info['Id']==image and info['Os']=='linux' and info['Architecture']=='amd64'
            and ref in info['RepoDigests'],'image')
    save(out,'image',dict(id=image,ref=ref,platform='linux/amd64'))
    root,disk=fresh(),fresh()
    require(root!=disk,'separate workspace')
    save(out,'workspace',[root,disk])
    stage(root,out)
    cmd('sudo','-n','/usr/bin/docker','image','save','--output',disk+'/image.tar',image,timeout=40)
    net=bridge([])['Id']
    require(not docker('ps','-aq'),'exclusive engine')
    addresses=resolve_public()
    rules=spec(addresses)
    host=cmd('sudo','-n','/usr/bin/readlink','/proc/1/ns/net')
    save(out,'plan-policy',dict(host=host,addresses=addresses,rules=rules.decode(),network=net))
    nft('-f','-',data=rules)
    snapshot=observe()
    try:
        save(out,'policy',snapshot)
        validate(snapshot,addresses,host)
        run(out,root,disk,image,version)
    finally:
        teardown(root,disk,out,image,net,snapshot)
    save(out,'late_review.json',replay(out,identity,cold=True))

if __name__=='__main__':
    def halt(*_):raise InterruptedError('interrupted')
    signal.signal(signal.SIGTERM,halt)
    main()
