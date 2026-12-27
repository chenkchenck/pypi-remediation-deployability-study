"""Isolated proxy integration for the synthetic packaging control only."""
import json
import os
import re
from pathlib import Path
import cold_control
from request_window import BOUND, canonical, require, unique


def manifest(cell, ids):
    require(re.fullmatch('[0-9a-f]{32}',cell) and len(ids)==2,'control cell')
    a,b=ids
    require(a['target_id']==b['target_id']=='synthetic-'+cell
            and len({cell,a['execution_id'],b['execution_id']})==3
            and all(re.fullmatch('[0-9a-f]{32}',r['execution_id']) for r in ids)
            and a['run_id']==b['run_id'] and re.fullmatch('[1-9][0-9]*',a['run_id'])
            and a['python_version']==b['python_version'] in ('3.11','3.12','3.13')
            and [a['stage'],b['stage']]==['dependency_resolution','dependency_acquisition'],
            'control identities')
    return dict(cell=cell,bindings=ids,synthetic=True,production_eligible=False)


def create(cache, audit):
    raw=(cache/'control.json').read_bytes()
    doc=json.loads(raw,object_pairs_hook=unique)
    require(raw==canonical(manifest(doc['cell'],doc['bindings'])),'control manifest')
    directory=audit/'cold'
    directory.mkdir(mode=0o700,exist_ok=False)

    def write(name,data):
        path=directory/name
        with path.open('xb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
        require(path.read_bytes()==data,'cold evidence write')
        return cold_control.digest(data)

    def peer(info):
        w=BOUND.get()
        w.current()
        write(w.key['connection']+'.tls',canonical(dict(window=w.key,context=w.ctx,peer=info)))

    def save(identity,url,body):
        w=BOUND.get()
        require(identity=={**{k:w.ctx[k] for k in doc['bindings'][0]},**w.key},
                'transfer window')
        name=w.key['connection']
        tls=json.loads((directory/(name+'.tls')).read_bytes(),object_pairs_hook=unique)
        require(tls['window']==w.key and tls['context']==w.ctx and tls['peer']['url']==url,'TLS receipt')
        sha=write(name+'.body',body)
        write(name+'.json',canonical(dict(identity=identity,url=url,sha256=sha,bytes=len(body))))
        return sha

    return cold_control.WindowControl(doc['bindings'],cold_control.restricted_transport(peer),save,1000000)


def install(src):
    """Only on a disposable copy verified by handler_overlay."""
    proxy=src/'stage2_framework/layer_b_proxy.py'
    text=cold_control.handler_overlay(proxy.read_text())
    site='    handler = _make_handler(\n'
    require(text.count(site)==1,'cold handler entry')
    text=text.replace(site,'    from cold_sidecar import create\n'+site+
                      '        control=create(cache_dir,audit_log_path.parent),\n')
    compile(text,'cold-proxy','exec')
    for name in ('cold_sidecar','cold_control','onefile','request_window','cache_admission','index_evidence'):
        with (src/(name+'.py')).open('xb') as f:
            f.write(Path(__file__).with_name(name+'.py').read_bytes())
    proxy.write_text(text)
