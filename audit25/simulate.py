"""Local regression only. Never upload the synthetic results as observations."""
import tempfile
import run
from verify import *

with tempfile.TemporaryDirectory() as tmp:
    base=Path(tmp)
    run.release=base/'release'
    extract(run.release)
    run.pkg=run.release/'package'
    run.parents=base/'parents'
    run.out=base/'merged'
    expected=run.plan(run.out)
    stages=('metadata_verification artifact_acquisition artifact_integrity_verification compatibility_inspection '
            'dependency_resolution dependency_acquisition build_and_installation import_smoke_test evidence_archival').split()
    for name,v in run.versions.items():
        d=run.parents/name
        d.mkdir(parents=True)
        write(d/'network_isolation_preflight_shard0.json',dict(overall_status='COMPLETE_PASS',core_passed=True,all_passed=True,exit_code=0))
        write(d/'layer_a_manifest_shard0.json',{'simulated':True})
        with (d/run.raw).open('wb') as f:
            for t,py,p in sorted(expected):
                if py==v:
                    f.write(encode(dict(target_id=t,python_version=v,os='linux',architecture='amd64',
                        image_digest=IMAGES[v].split('@')[1],sandbox_backend='ephemeral_vm_docker',
                        stage_status=dict.fromkeys(stages,'passed'),overall_status='installed_verified',
                        evidence_manifest=dict(stage_logs=dict.fromkeys(stages,dict(exit_code=0))),
                        start_time='2020-01-01T00:00:00Z',end_time='2020-01-01T00:00:01Z'))+b'\n')
        run.execute('scripts/export_stage2_results.py','--results-jsonl',d/run.raw,'--output-csv',d/run.csvname)
    run.merged()
    print('SIMULATION ONLY: 3 shards, 1155 keys, 6 sensitivity rows, 3 estimates')
