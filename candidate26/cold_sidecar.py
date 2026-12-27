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
    directory.mkdir(mode=0o755,exist_ok=False)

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


def network_name(row):
    from request_window import FIELDS
    doc=row['cold_manifest']
    cell=doc['cell']
    require(row['synthetic'] is True and row['admission_probe'] is True and
            row['production_eligible'] is False and row['attempt']=='1' and
            not {'onefile_probe','isolated_tls_fixture','joined_cell'}.intersection(row),
            'cold scope')
    require(doc==manifest(cell,doc['bindings']) and
            {k:row[k] for k in FIELDS} in doc['bindings'],'cold binding')
    return 'fixture26-'+cell


def attachment(row,net,peer,target):
    """Called after public_probe validates the dual-homed proxy and internal client."""
    from proxy_contract import address_plan
    name=network_name(row)
    members=net['Containers']
    plan=address_plan(net['IPAM'],members)
    for info in [peer]+([target] if target is not None else []):
        observed=info['NetworkSettings']['Networks'][name]
        member=members[info['Id']]
        require(observed['EndpointID']==member['EndpointID'] and
                observed['IPAddress']+'/'+str(observed['IPPrefixLen'])==member['IPv4Address']
                and not observed.get('GlobalIPv6Address'),'cold endpoint')
    state=peer['State']
    require(state['Running'] is True and not state['Restarting'] and
            not state['Paused'] and peer['RestartCount']==0 and state['StartedAt'],'cold lifecycle')
    return dict(network=net['Id'],plan=plan,proxy=peer['Id'],image=peer['Image'],
                started=state['StartedAt'],attachments=peer['NetworkSettings']['Networks'],
                member=members[peer['Id']])


def client_command(row):
    """Only the metadata-only control can reach this synthetic download path."""
    from ipaddress import IPv4Address,IPv4Network
    from rehearsal import IMAGES
    from cold_target import NAME,build
    import base64
    network_name(row)
    ip=row['proxy_ip']
    require(any(IPv4Address(ip) in IPv4Network(block) for block in
                ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')),'cold address')
    require(row['image']==IMAGES[row['python_version']],'cold image')
    target='/tmp/'+NAME
    mode=(['install','--dry-run','--ignore-installed','--report','/mnt/stage2_report/report.json']
          if row['stage']=='dependency_resolution' else ['download','--dest','/mnt/stage2_report/downloads'])
    payload=base64.b64encode(build()).decode('ascii')
    code="""import base64,os,sys
from pathlib import Path
path=Path(sys.argv[1])
body=base64.b64decode(sys.argv[2],validate=True)
if not path.exists():
    with path.open('xb') as f:f.write(body)
if path.is_symlink() or path.read_bytes()!=body:raise ValueError('control bytes')
os.execv(sys.executable,[sys.executable,'-I','-B','-m','pip',*sys.argv[3:]])
"""
    return [row['image'],'python','-I','-S','-B','-c',code,target,payload,
            '--isolated','--disable-pip-version-check','--no-cache-dir','--no-input',
            '--retries','0',*mode,'--only-binary=:all:','--trusted-host',ip,
            '--index-url','http://'+ip+':18080/simple/',target]
