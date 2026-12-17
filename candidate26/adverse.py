"""Synthetic, network-disabled fault probes through the frozen pipeline."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid
import zipfile

import report_guard
from cell26 import execute, fingerprint
import offline_receipt
from diagnose import diagnose
from rehearsal import prepare, stages, IMAGES
from stage_review import digest, require, review_stage

CASES = {'control': None, 'unavailable': stages[4], 'lost_report': stages[4],
         'import_error': stages[7]}
BINDINGS = ('synthetic', 'run_id', 'attempt', 'commit', 'image', 'fingerprint')


def save(path, obj):
    raw = json.dumps(obj, sort_keys=True, allow_nan=False).encode()
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(path.read_bytes() == raw, 'archive readback')
    return hashlib.sha256(raw).hexdigest()


def fixture(original, folder, mode):
    folder.mkdir()
    wheel = folder / original.name
    with zipfile.ZipFile(original) as src, zipfile.ZipFile(wheel, 'x') as dst:
        for name in src.namelist():
            data = src.read(name)
            if mode == 'unavailable' and name.endswith('/METADATA'):
                data += b'Requires-Dist: missing-synthetic-fixture==1\n'
            if mode == 'import_error' and name == 'fixture.py':
                data = b'raise ImportError("synthetic-import-fault")\n'
            dst.writestr(zipfile.ZipInfo(name), data)
    return wheel


def observations(cell):
    mode = cell['mode']
    failure = CASES[mode]
    expected = stages[:stages.index(failure)+1] if failure else stages
    result = cell['result']
    evidence = result['evidence_manifest']
    logs = evidence['stage_logs']
    rows = cell['records']
    require(cell['synthetic'] is True and cell['cleanup'] is True and cell['attempt']=='1', 'scope')
    require(result['failure_stage'] == failure and result['overall_status'] ==
            ('failed' if failure else 'installed_verified'), 'pipeline status')
    require([r['stage'] for r in rows] == expected and set(logs)==set(expected), 'executed prefix')
    require(set(result['stage_status']) == set(stages), 'stage inventory')
    for k in ('execution_id', 'container', 'anchor', 'parent'):
        require(len({r[k] for r in rows})==len(rows), 'duplicate '+k)
    require(evidence['measurement_tool_error'] is (mode=='lost_report'), 'tool status')
    for r in rows:
        stage = r['stage']
        log = logs[stage]
        require(all(r[k]==cell[k] for k in BINDINGS) and r['python_version']==cell['key'][1]
                and r['target_id']==cell['key'][0], 'binding')
        require(log['execution_id']==r['execution_id'] and log['exit_code']==r['state']['ExitCode']
                and all(log[k]==r[k] for k in ('stdout','stderr')), 'log binding')
        require(log['measurement_tool_error'] is (mode=='lost_report' and stage==failure), 'tool log')
        require((log['exit_code']!=0) == (stage==failure and mode!='lost_report'), 'exit')
        require(result['stage_status'][stage]==('failed' if stage==failure else 'passed'), 'transition')
    if failure:
        require(all(result['stage_status'][s]=='not_applicable' for s in stages[len(rows):-1]), 'skipped')
    if mode=='lost_report':
        require(result['failure_category']=='measurement_tool_error' and
                evidence['measurement_tool_error_reasons'] and rows[-1]['withheld'] is True, 'lost report')
    if mode=='import_error':
        require('ImportError: synthetic-import-fault' in logs[failure]['stderr'], 'import marker')
    if mode=='unavailable':
        require('missing-synthetic-fixture' in logs[failure]['stderr'], 'resolver marker')
    installed = stages[6] in logs
    require(evidence['artifact_sha256_verified_before_install'] is installed and
            evidence['layer_c_replay_verified'] is installed, 'preinstall evidence')
    if installed:
        require('VERIFIED_ARTIFACT_SHA256='+result['artifact_sha256'] in logs[stages[6]]['stdout'], 'marker')
    return dict(installation_observed='passed' if installed else 'not_run',
                import_observed=result['stage_status'][stages[7]],
                archival_stage_executed=stages[-1] in logs,
                framework_archival_label=result['stage_status'][stages[-1]])


def review(cell):
    observed = observations(cell)
    result = cell['result']
    checks = [review_stage(r, cell['cleanup']) for r in cell['records']]
    diagnosis = diagnose(result,cell['records'][-1]['state']['OOMKilled'])
    invalid = (result['failure_category'] in ('measurement_tool_error','infrastructure_error')
               or any(c['measurement_validity']=='invalid' for c in checks))
    return dict(observed, scope='synthetic', raw_digest=digest(cell), diagnosis=diagnosis,
                stages=checks, measurement_validity='invalid' if invalid else 'INCONCLUSIVE',
                installation_endpoint=None, import_endpoint=None, production_eligible=False)


def probe(path, version, mode, dest):
    from stage2_framework.host_runner import ContainerSandboxRunner
    from stage2_framework.sandbox_runner import SandboxConfig
    from stage2_framework.pipeline import run_target_in_environment

    image = IMAGES[version]
    target = dict(target_id='synthetic-'+mode, canonical_name='fixture', canonical_version='1',
                  artifact_filename=path.name, artifact_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                  artifact_group='wheel', design_weight=1)
    cfg = SandboxConfig('ephemeral_vm_docker',image.split('@')[1],version,memory_mb=4096)
    identity = dict(synthetic=True,run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],
                    commit=os.environ['GITHUB_SHA'],image=image,fingerprint=fingerprint)
    cell = dict(identity, mode=mode, key=[target['target_id'],version,'linux/amd64'],records=[])
    rows = cell['records']

    def adapter(args, timeout):
        require(timeout==180 and args[:3]==['docker','run','--rm'] and '--network=none' in args, 'offline only')
        r = rows[-1]
        resolution = r['stage']=='dependency_resolution'
        launch = ['--env=PIP_NO_INDEX=1','--env=PIP_FIND_LINKS=/mnt/offline_cache',
                  f'--volume={path.parent}:/mnt/cache:ro', f'--volume={path.parent}:/mnt/offline_cache:ro',
                  *args[args.index(image):]]
        if resolution:
            report_guard.before(root/'report',r)
        r['cache_sources'] = {d:str(path.parent) for d in ('/mnt/cache','/mnt/offline_cache')}
        proc = execute(root,r,launch,lifetime_image=image)
        proc.oom_killed = r['state']['OOMKilled']
        if r.get('timeout'):
            raise subprocess.TimeoutExpired(args,timeout,output=proc.stdout,stderr=proc.stderr)
        if resolution and not proc.returncode:
            raw = report_guard.collect(root/'report',r,target,version)
            require(len(r['report']['install'])==1,'unexpected dependency')
            r['withheld'] = mode=='lost_report'
            if not r['withheld']:
                report_dir = host._execution_report_dir(target,cfg,r['execution_id'])
                with (report_dir/'pip_report.json').open('xb') as stream:
                    stream.write(raw)
        return proc

    host = ContainerSandboxRunner('docker',path.parent,path.parent,image_ref_map=IMAGES,
                                  exec_fn=adapter,execution_id_factory=lambda:rows[-1]['execution_id'])

    class Offline:
        def run_stage(self,stage,target,cfg,offline_mode=False):
            rows.append(dict(identity,stage=stage,python_version=version,target_id=target['target_id'],
                             admission_probe=True,execution_id=uuid.uuid4().hex,
                             requested_offline=offline_mode,forced_offline=True))
            return host.run_stage(stage,target,cfg,offline_mode=True)

    stem = version+'-'+mode
    def checked(c):
        diagnostic = review(c)
        require(all(x['measurement_validity']=='INCONCLUSIVE' and
                    not set(x['signals'])-{'leaf_terminal_unproven','leaf_read_loss'}
                    for x in diagnostic['stages']), 'unexpected host signals')
        return diagnostic

    with offline_receipt.exercise(cell,dest/(stem+'.json'),checked) as root:
        cell['result'] = run_target_in_environment(target,cfg,Offline(),path.name,target['artifact_sha256'],
                                                   offline_cache_dir=path.parent)
    print(stem, len(rows), review(cell)['measurement_validity'],flush=True)


def export_cases(temp,dest):
    import sys
    import outcome_guard as g
    from verify import verify
    from measurement_review import evaluate
    cells={}
    records={}
    expected_files={}
    for version,image in IMAGES.items():
        for mode in CASES:
            stem=version+'-'+mode
            raw=(dest/(stem+'.json')).read_bytes()
            c=json.loads(raw,object_pairs_hook=g.unique)
            side=(dest/(stem+'.audit.json')).read_bytes()
            audit=json.loads(side,object_pairs_hook=g.unique)
            key=('synthetic-'+mode,version,g.PLATFORM)
            require(c['commit']==os.environ['GITHUB_SHA'] and c['run_id']==os.environ['GITHUB_RUN_ID']
                    and c['mode']==mode and c['key']==[key[0],version,'linux/amd64']
                    and c['image']==image and c['fingerprint']==fingerprint,'cell identity')
            require(g.encode(audit)==g.encode(dict(review(c),archive_sha256=g.sha(raw))),'audit changed')
            expected_files[stem+'.json']=g.sha(raw)
            expected_files[stem+'.audit.json']=g.sha(side)
            cells[key]=c
            records[key]=c['result']
    require({p.name for p in dest.iterdir()}==set(expected_files),'cell files')
    release=temp/'release'
    verify(release)
    src=dest/'diagnostic.jsonl'
    table=dest/'diagnostic.csv'
    source=b''.join(g.encode(records[key])+b'\n' for key in sorted(records))
    g.preflight(source,records)
    with src.open('xb') as f:
        f.write(source)
        f.flush()
        os.fsync(f.fileno())
    require(src.read_bytes()==source,'source write')
    proc=subprocess.run([sys.executable,'-I','-B',str(release/'package/scripts/export_stage2_results.py'),
                         '--results-jsonl',str(src),'--output-csv',str(table)],timeout=30,check=True)
    verify(release)
    require(src.read_bytes()==source,'source drift')
    report=evaluate(cells,source,table.read_bytes(),proxy=False)
    for name,expected in expected_files.items():
        require(g.sha((dest/name).read_bytes())==expected,'cell drift')
    # A complete diagnostic inventory says nothing about production eligibility.
    report.update(scope='synthetic',files=expected_files,run=os.environ['GITHUB_RUN_ID'],
                  commit=os.environ['GITHUB_SHA'],attempt='1',export_exit=proc.returncode)
    save(dest/'diagnostic.review.json',report)


if __name__=='__main__':
    require(os.environ.get('STAGE2_LEAF_WATCH')=='synthetic' and os.environ['GITHUB_RUN_ATTEMPT']=='1','scope')
    dest = Path(os.environ['RUNNER_TEMP'])/'adverse'
    dest.mkdir()
    with tempfile.TemporaryDirectory() as folder:
        temp = Path(folder)
        original = prepare(temp)
        for v in IMAGES:
            subprocess.run(["docker","pull","--platform","linux/amd64",IMAGES[v]],check=True)
            for case in CASES:
                probe(fixture(original,temp/(v+case),case),v,case,dest)
        paths = [dest/(v+'-'+mode+'.json') for v in IMAGES for mode in CASES]
        offline_receipt.verify_all(paths)
        export_cases(temp,dest)
        offline_receipt.verify_all(paths)
