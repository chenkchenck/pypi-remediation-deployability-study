"""Offline synthetic receipt replay. Supply independently obtained GitHub metadata."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import zipfile

from cold_receipt import verify_all
from public_probe import review_transfers,review_resources,quiet_parent
from rehearsal import IMAGES
from request_window import require, unique
from runtime26 import fingerprint

BRANCH='stage2-terminal-evidence-rc6'
REPO=1484467955
GROUPS=('onefile','metadata','cold-probe')
LIMIT=128*1024**2


def decode(raw):
    return json.loads(raw,object_pairs_hook=unique)


def identity(run,artifact,commit,rid,aid):
    require(re.fullmatch('[0-9a-f]{40}',commit) and rid>0 and aid>0 and
            run['repository']['id']==run['head_repository']['id']==REPO and
            run['id']==rid and run['head_sha']==commit and run['head_branch']==BRANCH and
            run['event']=='push' and run['path']=='.github/workflows/onefile.yml' and
            run['status']=='completed' and run['conclusion']=='success' and
            type(run['run_attempt']) is int and run['run_attempt']==1,'run identity')
    origin=artifact['workflow_run']
    require(artifact['id']==aid and artifact['name']=='bounded-onefile'
            and origin['id']==rid and origin['head_sha']==commit and origin['head_branch']==BRANCH
            and origin['repository_id']==origin['head_repository_id']==REPO,'artifact origin')


def unpack(blob,artifact,root):
    require(0<len(blob)<=LIMIT and len(blob)==artifact['size_in_bytes'] and
            'sha256:'+hashlib.sha256(blob).hexdigest()==artifact['digest'],'official digest')
    names={g+'/'+v+'.json' for g in GROUPS for v in IMAGES}
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        items=z.infolist()
        require(len(items)==len({i.filename for i in items})==36 and
                sum(i.file_size for i in items)<=LIMIT,'archive inventory')
        for item in items:
            name=item.filename
            require(item.orig_filename==name and not item.flag_bits&1 and item.file_size>0
                    and stat.S_IFMT(item.external_attr>>16) in (0,stat.S_IFREG)
                    and (name in names or re.fullmatch(
                        r'stage2-volumes/[a-f0-9]{32}\.(start|capture|end)\.json',name)),'archive member')
            dest=root/name
            dest.parent.mkdir(exist_ok=True)
            with dest.open('xb') as f:
                f.write(z.read(item))


def inspect(root,commit,rid):
    journal=root/'stage2-volumes'
    guards=set()
    executions=set()
    previous=0
    for group in GROUPS:
        for version,image in IMAGES.items():
            path=root/group/(version+'.json')
            raw=path.read_bytes()
            row=decode(raw)
            guard=row['volume_guard']
            b=guard['binding']
            k=b['id']
            require(re.fullmatch('[a-f0-9]{32}',k) and k not in guards,'claim reuse')
            guards.add(k)
            require(b==dict(id=k,run=str(rid),commit=commit,attempt='1',job='internal',
                            execution=row.get('execution_id'),cell=row.get('key'))
                    and row['run_id']==str(rid) and row['attempt']=='1' and row['commit']==commit
                    and row['image']==image and row['fingerprint']==fingerprint
                    and row['synthetic'] is True and row['production_eligible'] is False,'record identity')
            start,cap,end=[(journal/(k+'.'+suffix+'.json')).read_bytes()
                           for suffix in ('start','capture','end')]
            start_sha=hashlib.sha256(start).hexdigest()
            start,cap,end=map(decode,(start,cap,end))
            ids=[r['execution_id'] for r in row.get('records',[row])]
            count=3 if commit=='7ab78b6aed19ea5f178b7c32b4a450f05b0443ba' and rid==52239044242 else 7
            require(len(set(ids))==len(ids)==(count if group=='cold-probe' else 1)
                    and not executions.intersection(ids),'execution reuse')
            executions.update(ids)
            require(start['binding']==cap['binding']==end['binding']==b and guard['status']=='held'
                    and start_sha==guard['start_sha256']==cap['start_sha256']==end['start_sha256']
                    and cap['raw_sha256']==hashlib.sha256(raw).hexdigest()
                    and cap['filename']==path.name and cap['executions']==ids
                    and cap['network']==row['network_id'] and cap['proxy']==row['proxy_id']
                    and end['decision']=='clean' and end['loop']==row['loop']
                    and end['path']==row['quarantine'] and end['recovered']==row['host_recovered']
                    and all(row[x] is True for x in ('cleanup','detached','network_removed','proxy_removed'))
                    and previous<start['opened']<row['network_requested_at']<row['network_removed_at']
                    <cap['at']<end['closed'],'volume receipt')
            previous=end['closed']
            if group=='cold-probe':
                continue
            require(row['python_version']==version and row['removed'] is row['anchor_removed'] is True
                    and row['state']['ExitCode']==0 and row['state']['OOMKilled'] is False
                    and quiet_parent(row['parent_delta']),'client state')
            review_resources(row,row['cleanup'])
            events=[decode(line) for line in base64.b64decode(
                row['audit']['executions/'+row['execution_id']+'.jsonl'],validate=True).splitlines()]
            require([e['action'] for e in events]==['network_denied','fetched_and_cached','cache_hit']
                    +(['cache_hit'] if group=='onefile' else []) and all(
                    e[f]==row[f] for e in events for f in
                    ('run_id','target_id','execution_id','python_version','stage')),'client events')
            review_transfers(row,events,metadata=group=='metadata')
    verify_all(root/'cold-probe',journal,tuple(IMAGES))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name,kind in [('run',Path),('artifact',Path),('archive',Path),('commit',str),('rid',int),('aid',int)]:
        parser.add_argument(name,type=kind)
    args=parser.parse_args()
    run,artifact=map(lambda p:decode(p.read_bytes()),(args.run,args.artifact))
    identity(run,artifact,args.commit,args.rid,args.aid)
    os.environ.update(GITHUB_RUN_ID=str(args.rid),GITHUB_SHA=args.commit,GITHUB_RUN_ATTEMPT='1')
    with tempfile.TemporaryDirectory() as tmp:
        with args.archive.open('rb') as f:
            unpack(f.read(LIMIT+1),artifact,Path(tmp))
        inspect(Path(tmp),args.commit,args.rid)
    print(json.dumps(dict(scope='synthetic',run=args.rid,artifact=args.aid,
                          measurement_validity='INCONCLUSIVE',production_eligible=False)))
