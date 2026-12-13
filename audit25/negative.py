"""Run each case in an isolated child. Exit 23 means an explicit policy rejection."""
from verify import *
import run,sys,os,tempfile,traceback,shutil
from unittest.mock import patch

dest=Path(sys.argv[1]).resolve()
dest.mkdir()
summary=[]
mapping=['R01/R02','R02','R03','R07','R08','R08','R05','R12','R02/R05','R04','R10','R09','R08','R05','R09','R04']

def case(i,label,reason,fn):
    path=dest/f'N{i:02}-{label}.log'
    marker.unlink(missing_ok=True)
    pid=os.fork()
    if not pid:
        with path.open('w') as log:
            os.dup2(log.fileno(),1)
            os.dup2(log.fileno(),2)
            try:
                fn()
                marker.touch()
                code=0
            except ValueError as exc:
                print(str(exc),file=log)
                code=23
            except BaseException:
                traceback.print_exc(file=log)
                code=1
        os._exit(code)
    code=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
    msg=path.read_text().strip()
    blocked=not marker.exists()
    good=(code==23 and reason in msg and blocked) if reason else (code==0 and not blocked)
    record=dict(test_id=f'N{i:02}',repair=mapping[i-1],subcase_id=label,
        expected_outcome='reject' if reason else 'allow',actual_outcome={0:'allow',23:'reject'}.get(code,'error'),
        expected_rejection_reason=reason,actual_rejection_reason=msg,exit_code=code,execution_blocked=blocked,
        baseline_commit_sha=BASE,evidence_path=path.name,status='PASS' if good else 'FAIL')
    summary.append(record)
    with path.open('a') as f:
        print(json.dumps(record),file=f)
    write(dest/'results.json',summary)
    if not good:
        print(record,flush=True)

with tempfile.TemporaryDirectory() as tmp:
    base=Path(tmp)
    marker=base/'executed'
    run.release=base/'release'
    extract(run.release)
    run.pkg=run.release/'package'
    source=run.pkg/'scripts/export_stage2_results.py'
    sentinel=f'from pathlib import Path;Path({str(marker)!r}).touch()'
    def release_case(i,bad):
        if bad:
            inv=read(run.release/'inventory.json')
            name=str(source.relative_to(run.pkg))
            if i==3:
                (run.release/'verify_release.py').write_text(sentinel+';exit(0)')
            elif i==2:
                inv[name][1]='0'*64
                write(run.release/'inventory.json',inv)
            elif i==10:
                source.write_text(sentinel)
                (run.pkg/'scripts/validate_stage2_results.py').write_text(sentinel)
                (run.release.parent/'fake.jsonl').write_text('{"nonempty":true}')
            else:
                if i==16:
                    verify(run.release)
                b=source.read_bytes()
                source.write_bytes(bytes([b[0]^1])+b[1:])
                if i==9:
                    inv[name][1]=digest(source)
                    write(run.release/'inventory.json',inv)
                    write(base/'provenance.json',dict(inventory_sha256=sha(encode(inv)),source_sha256=digest(source)))
        run.execute('scripts/export_stage2_results.py','--help')
        run.execute('scripts/validate_stage2_results.py','--help')
    for i,why in [(1,'source digest'),(2,'inventory mismatch'),(3,'untrusted artifact member'),
                  (9,'source digest'),(10,'source digest'),(16,'source digest')]:
        case(i,'control','',lambda:release_case(i,False))
        case(i,'mutated',why,lambda:release_case(i,True))
        shutil.rmtree(run.release)
        extract(run.release)
    for suffix,valid,invalid in [('csv','a\n1\n','a\n'),('jsonl','{"a":1}\n',' \n')]:
        p=base/('data.'+suffix)
        for label,data,why in [('control',valid,''),('missing',None,'missing'),('zero','','empty'),('no-record',invalid,'invalid records')]:
            if data is None:p.unlink()
            else:p.write_text(data)
            case(4,suffix+'-'+label,why,lambda:rows(p))
    full=run.plan(base/'plan')
    pilot=run.selection(base/'pilot')
    check(len(full)==1155 and len(pilot)==36,'plan sizes')
    for label,e in [('pilot',pilot),('merged',full)]+[(v,{k for k in full if k[1]==v}) for v in VERSIONS]:
        data=[dict(target_id=t,python_version=v,platform_profile=p) for t,v,p in sorted(e)]
        for i in (5,6,13):
            case(i,label+'-control','',lambda:keys(data,e))
        case(5,label,'missing',lambda:keys(data[1:],e))
        case(6,label,'wrong_platform',lambda:keys([dict(data[0],platform_profile='other')]+data[1:],e))
        case(13,label+'-duplicate','duplicate',lambda:keys(data+data[:1],e))
        case(13,label+'-extra','extra',lambda:keys(data+[dict(data[0],target_id='unknown')],e))
    good=dict(workflow_commit_sha=BASE,run_id='123',run_attempt='1',archive_sha256=SHA,
              input_data_sha256=digest(ROOT/P2),experiment_config_sha256=digest(ROOT/WF),job_identity='full311')
    for i,fields in [(7,['workflow_commit_sha','run_id','run_attempt']),(8,['archive_sha256','run_id','job_identity','run_attempt','experiment_config_sha256','files']),
                     (14,['input_data_sha256','experiment_config_sha256'])]:
        d=base/'parents/full311'
        d.mkdir(parents=True,exist_ok=True)
        (d/'results.csv').write_text('abc')
        def parent(field):
            info=dict(**good,complete=True,files=run.files(d))
            if field:info[field]='changed'
            write(d/'provenance.json',info)
            run.parents=d.parent
            run.env['NEEDS']=json.dumps({'full311':dict(result='success',outputs=dict(artifact_id='123',seal=digest(d/'provenance.json')))})
            with patch.object(run,'identity',return_value=good):
                run.verify_parent('full311')
        case(i,'control','',lambda:parent(None))
        for k in fields:
            case(i,k,'binding '+k,lambda:parent(k))
    for v in VERSIONS:
        r=dict(python_version=v,image_digest=IMAGES[v].split('@')[1])
        case(11,v+'-control','',lambda:image(r))
        case(11,v,'image digest',lambda:image(dict(r,image_digest='sha256:'+'0'*64)))
    def launch(change):
        run.job='full311'
        run.parents=base/'parents'
        run.out=base
        run.env.update(REVOKED='yes' if change=='revoked' else '',GITHUB_RUN_ID='123',GITHUB_RUN_ATTEMPT='1')
        g=run.parents/'pilot_gate'
        g.mkdir(exist_ok=True)
        write(g/run.pg,dict(decision='GO'))
        t=int(run.time.time())-(90000 if change=='expired' else 0)
        record=dict(**good,issued_at=t,expires_at=t+86400,authorization_id='test')
        if change in good:record[change]='other'
        auth=g/run.credential
        if change=='missing':auth.unlink(missing_ok=True)
        else:write(auth,record)
        with patch.object(run,'binding',return_value=good),patch.object(run,'report',return_value=dict(decision='GO')),patch.object(run,'experiment',side_effect=lambda v:marker.touch()):
            run.full()
    for i,changes in [(12,['missing']),(15,['expired','revoked','archive_sha256','run_id','run_attempt'])]:
        case(i,'control','',lambda:launch(None))
        for change in changes:
            case(i,change,'binding '+change if change in good else change,lambda:launch(change))
check(len({r['test_id'] for r in summary})==16 and all(r['status']=='PASS' for r in summary),'negative suite')
print('All cases passed',len(summary))
