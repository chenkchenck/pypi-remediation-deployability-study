import sys,unittest,csv
from pathlib import Path
from unittest.mock import patch
from measured_endpoints import PLATFORM,validate

def synthetic_pins(rows,reviews):
    from verify import IMAGES
    from runtime26 import fingerprint
    from outcome_guard import sha,encode
    pins=dict(commit=sha(b'test-only')[:40],run_id='123',attempt='1')
    pairs={}
    for row,review in zip(rows,reviews,strict=True):
        key=tuple(review['key'])
        image=IMAGES[key[1]]
        review.update(pins,image=image,fingerprint=fingerprint,cell_sha256=sha(encode(key)))
        row.update(image_digest=image.split('@')[1])
        pairs[key]=sha(encode([row,review]))
    return dict(pins,pairs=pairs)


class Gate(unittest.TestCase):
    def test_complete(self):
        versions=('3.11','3.12','3.13')
        # Only the measurement outcomes are synthetic. Preserve all 420 design rows.
        with (Path(__file__).resolve().parents[1]/'data/p2_target_results.csv').open(
                encoding='utf-8-sig',newline='') as f:
            cohort=list(csv.DictReader(f,strict=True))
        rows=[dict(target_id=r['target_id'],python_version=v,platform_profile=PLATFORM,
                   design_weight=r['design_weight'],canonical_name=r['canonical_name'],
                   canonical_version=r['canonical_version'],
                   install='success',build='success',import_smoke_test='success',failure_stage='',
                   failure_class='',failure_rationale='',overall_status='installed_verified',
                   end_to_end_verified='success',measurement_tool_error='false',network_denied_count='0') for r in cohort
              if r['usability_status'] in ('usable','yanked_release') for v in versions]
        reviews=[dict(key=[r['target_id'],r['python_version'],PLATFORM],install='success',
                      build='success',import_smoke_test='success',failure_stage=None,original_category=None,
                      statistical_endpoint=1,measurement_validity='valid',issues=[],
                      production_eligible=True,infrastructure_error=False) for r in rows]
        with patch.object(sys,'path',[str(Path(__file__).resolve().parents[1]/'audit25'),*sys.path]):
            pins=synthetic_pins(rows,reviews)
            validate(cohort,rows,reviews[::-1],versions,trusted=pins)
            with self.assertRaisesRegex(ValueError,'independent pins required'):
                validate(cohort,rows,reviews,versions)
            for bad in (reviews[:-1],reviews+[reviews[0]],reviews[:-1]+[reviews[0]]):
                with self.assertRaisesRegex(ValueError,'review matrix'):
                    validate(cohort,rows,bad,versions,trusted=pins)
            for i in (0,-1):
                for k,v in [('production_eligible',False),('issues',['monitor']),
                            ('measurement_validity','INCONCLUSIVE'),('infrastructure_error',True),
                            ('statistical_endpoint',None),('statistical_endpoint',True),('install','failed')]:
                    with self.subTest(i=i,k=k),patch.dict(reviews[i],{k:v}),self.assertRaisesRegex(
                            ValueError,'endpoint disagreement' if k in ('statistical_endpoint','install') else 'endpoint validity'):
                        validate(cohort,rows,reviews,versions,trusted=pins)

                for field,val,reason in [
                    ('run_id','124','review origin'),('attempt','2','review origin'),
                    ('commit','b'*40,'review origin'),('image',reviews[1]['image'],'environment identity'),
                    ('fingerprint','c'*64,'environment identity'),
                    ('cell_sha256',reviews[1]['cell_sha256'],'cell identity'),
                    ('cell_sha256','d'*64,'review pair digest')]:
                    with self.subTest(i=i,field=field),patch.dict(reviews[i],{field:val}),self.assertRaisesRegex(ValueError,reason):
                        validate(cohort,rows,reviews,versions,trusted=pins)
                with patch.dict(rows[i],image_digest=rows[1]['image_digest']),self.assertRaisesRegex(ValueError,'environment identity'):
                    validate(cohort,rows,reviews,versions,trusted=pins)
                with patch.dict(rows[i],source_jsonl_sha256='a'*64),self.assertRaisesRegex(ValueError,'review pair digest'):
                    validate(cohort,rows,reviews,versions,trusted=pins)

            # Re-pin after mutation, including contradictions signed on both sides.
            for i in (0,-1):
                for key,val,reason in (
                    ('measurement_tool_error','true','measurement integrity'),
                    ('network_denied_count','1','measurement integrity'),
                    ('build','failed','build/import disagreement'),
                    ('import_smoke_test','failed','build/import disagreement'),
                    ('failure_stage','dependency_resolution','failure binding'),
                    ('failure_class','infrastructure_error','failure binding'),
                    ('overall_status','failed','pipeline transition')):
                    with self.subTest(i=i,key=key),patch.dict(rows[i],{key:val}):
                        new=synthetic_pins(rows,reviews)
                        with self.assertRaisesRegex(ValueError,reason):
                            validate(cohort,rows,reviews,versions,trusted=new)
                with patch.dict(rows[i],import_smoke_test='failed'),patch.dict(reviews[i],import_smoke_test='failed'):
                    with self.assertRaisesRegex(ValueError,'build/import disagreement'):
                        validate(cohort,rows,reviews,versions,trusted=synthetic_pins(rows,reviews))
                for stage,category,build,smoke,value in [
                    ('dependency_resolution','dependency_resolution_failure','not_applicable','not_applicable',0),
                    ('build_and_installation','build_failure','failed','not_applicable',0),
                    ('import_smoke_test','package_failure','success','failed',1),
                    ('import_smoke_test','import_mapping_unavailable','success','not_applicable_pending_import_mapping',1)]:
                    common=dict(failure_stage=stage,build=build,import_smoke_test=smoke,
                                install='success' if value else 'failed')
                    with self.subTest(i=i,stage=stage,category=category),patch.dict(rows[i],**common,
                         overall_status='failed',failure_class=category,failure_rationale='synthetic',
                         end_to_end_verified='failed'),patch.dict(reviews[i],**common,
                         original_category=category,statistical_endpoint=value):
                        validate(cohort,rows,reviews,versions,trusted=synthetic_pins(rows,reviews))

            for key in ('canonical_name','canonical_version','design_weight'):
                for i in (0,-1):
                    with self.subTest(i=i,key=key),patch.dict(rows[i],{key:'tampered'}):
                        with self.assertRaisesRegex(ValueError,'export '+key):
                            validate(cohort,rows,reviews,versions,trusted=synthetic_pins(rows,reviews))
            extra=cohort+[cohort[0]]
            short=list(cohort)
            short.remove(next(a for a in cohort if a['usability_status']=='not_found'))
            for wrong,reason in [(extra,'duplicate'),(short,'frame size')]:
                with self.assertRaisesRegex(ValueError,reason):
                    validate(wrong,rows,reviews,versions,trusted=pins)
            yanked=next(a for a in cohort if a['usability_status']=='yanked_release')
            for item,field,val,reason in [
                (yanked,'usability_status','usable','P2 identity'),
                (cohort[0],'sampling_group','typo','sampling_group'),
                (cohort[0],'stratum_id','other','P2 identity'),
                (cohort[0],'inclusion_probability','0','P2 identity')]:
                with self.subTest(field=field),patch.dict(item,{field:val}),self.assertRaisesRegex(ValueError,reason):
                    validate(cohort,rows,reviews,versions,trusted=pins)


class FullIntake(unittest.TestCase):
    def test_shard_chain(self):
        import io
        from measured_endpoints import validate_full
        from test_outcome_guard import fixture
        from outcome_guard import encode,sha,projection,STAGES
        with patch.object(sys,'path',[str(Path(__file__).resolve().parents[1]/'audit25'),*sys.path]):
            import stat_gate
            from verify import IMAGES
            data=sorted((x for x in stat_gate.fixed_sample()
                         if x['usability_status'] in ('usable','yanked_release')),key=lambda x:x['target_id'])
            parts={}
            reviews=[]
            rows=[]
            for version in ('3.11','3.12','3.13'):
                for i in range(2):
                    name=version+'-'+str(i)
                    items=[]
                    for d in data[i::2]:
                        r=fixture()
                        r.update({k:d[k] for k in ('target_id','canonical_name','canonical_version','design_weight')})
                        r.update(python_version=version,image_digest=IMAGES[version].split('@')[1])
                        stages=[]
                        r['evidence_manifest']['measurement_tool_error_reasons']=[]
                        for s,log in r['evidence_manifest']['stage_logs'].items():
                            log['execution_id']=name+'-'+d['target_id']+'-'+s
                            log.update(stdout='',stderr='',
                                report_parse_status='ok' if s==STAGES[4] else 'not_applicable',
                                audit_status='ok' if s in STAGES[4:6] else 'not_applicable')
                            stages.append(dict(stage=s,execution_id=log['execution_id'],log_sha256=sha(encode(log,True)),
                                host=dict(execution_id=log['execution_id'],measurement_validity='valid',signals=[])))
                        items.append(r)
                        reviews.append(dict(key=[d['target_id'],version,PLATFORM],shard=name,stages=stages,
                            record_sha256=sha(encode(r)),install='success',build='success',
                            import_smoke_test='success',failure_stage=None,original_category=None,
                            measurement_validity='valid',production_eligible=True,issues=[],
                            infrastructure_error=False,statistical_endpoint=1))
                    raw=b''.join(encode(r)+b'\n' for r in items)
                    digest=sha(raw)
                    block=[projection(r,digest) for r in items]
                    rows.extend(block)
                    f=io.StringIO(newline='')
                    w=csv.DictWriter(f,fieldnames=list(block[0]))
                    w.writeheader()
                    w.writerows(block)
                    parts[name]=(raw,f.getvalue().encode())
            pins=synthetic_pins(rows,reviews)
            def run():
                pins['shards']={k:list(map(sha,p)) for k,p in parts.items()}
                return validate_full(parts,reviews,trusted=pins)
            self.assertEqual(run(),dict(shards=6,keys=1155,execution_ids=10395))
            with patch.dict(parts):
                del parts['3.11-1']
                with self.assertRaisesRegex(ValueError,'six shards'):run()
            with patch.dict(parts,{'3.11-0':parts['3.11-1']}),self.assertRaisesRegex(ValueError,'shard allocation'):
                run()
            with patch.dict(reviews[0],record_sha256='0'*64),self.assertRaisesRegex(ValueError,'host record binding'):
                run()
            import json
            # Rebuild all digests, including the independent review pair, for
            # contradictions invisible to checks on just the CSV summary.
            import copy
            def mutate(edit):
                old=parts['3.11-0']
                block=[json.loads(line) for line in old[0].splitlines()]
                record=block[0]
                host=copy.deepcopy(reviews[0])
                edit(record,host)
                host['record_sha256']=sha(encode(record))
                source=b''.join(encode(r)+b'\n' for r in block)
                digest=sha(source)
                newrows=[projection(r,digest) for r in block]
                buf=io.StringIO(newline='')
                writer=csv.DictWriter(buf,fieldnames=list(newrows[0]))
                writer.writeheader()
                writer.writerows(newrows)
                staged=dict(parts,**{'3.11-0':(source,buf.getvalue().encode())})
                heads=[host,*reviews[1:]]
                newpins=synthetic_pins(newrows+rows[len(block):],heads)
                newpins['shards']={k:list(map(sha,p)) for k,p in staged.items()}
                return validate_full(staged,heads,trusted=newpins)

            def change_log(record,host,stage,**changes):
                log=record['evidence_manifest']['stage_logs'][STAGES[stage]]
                log.update(changes)
                host['stages'][stage]['log_sha256']=sha(encode(log,True))

            def normal_failure(r,h,category,index):
                failed=fixture(category)
                for k in ('overall_status','failure_category','failure_stage','failure_rationale','stage_status'):
                    r[k]=failed[k]
                logs=r['evidence_manifest']['stage_logs']
                for name in STAGES[index+1:]:
                    del logs[name]
                h['stages']=h['stages'][:index+1]
                h.update(original_category=category,failure_stage=STAGES[index],
                         install='success' if index==7 else 'failed',statistical_endpoint=int(index==7),
                         build='success' if index==7 else 'not_applicable',
                         import_smoke_test='failed' if index==7 else 'not_applicable')
                change_log(r,h,index,exit_code=1,stderr='package error',
                           report_parse_status='not_expected_on_nonzero_exit' if index==4 else 'not_applicable')
            for category,index in [('package_failure',7),('dependency_resolution_failure',4)]:
                with self.subTest(normal=category):
                    result=mutate(lambda r,h:normal_failure(r,h,category,index))
                    self.assertEqual(result['execution_ids'],10395-8+index)
            for error,edit in [
                ('tool evidence',lambda r,h:r['evidence_manifest'].update(measurement_tool_error_reasons=['report lost'])),
                ('denial inventory',lambda r,h:r['evidence_manifest'].update(network_denied_events={})),
                ('resolution evidence',lambda r,h:change_log(r,h,4,report_parse_status='missing')),
                ('proxy evidence',lambda r,h:change_log(r,h,5,audit_status='missing')),
                ('resource evidence',lambda r,h:change_log(r,h,0,stderr='[Errno 28] No space left on device')),
                ('host stage binding',lambda r,h:h['stages'][0].update(log_sha256='0'*64)),
                ('stage validity',lambda r,h:h['stages'][-1]['host'].update(measurement_validity='INCONCLUSIVE')),
                ('stage validity',lambda r,h:h['stages'][0]['host'].update(signals=['monitor_error'])),
                ('stage inventory',lambda r,h:h['stages'].pop()),
                ('stage stream',lambda r,h:change_log(r,h,2,stdout=None)),
            ]:
                with self.subTest(reason=error),self.assertRaisesRegex(ValueError,error):
                    mutate(edit)

            name='3.11-1'
            raw,export=parts[name]
            lines=raw.splitlines(keepends=True)
            r=json.loads(lines[0])
            s='metadata_verification'
            r['evidence_manifest']['stage_logs'][s]['execution_id']='3.11-0-'+data[0]['target_id']+'-'+s
            log=r['evidence_manifest']['stage_logs'][s]
            stage=reviews[193]['stages'][0]
            stage['host']['execution_id']=stage['execution_id']=log['execution_id']
            stage['log_sha256']=sha(encode(log,True))
            lines[0]=encode(r)+b'\n'
            # Rebuild every affected export, pair pin and shard digest. A valid
            # local shard must still be rejected for reusing another shard's ID.
            raw=b''.join(lines)
            digest=sha(raw)
            block=[projection(json.loads(line),digest) for line in lines]
            rows[193:385]=block
            f=io.StringIO(newline='')
            w=csv.DictWriter(f,fieldnames=list(block[0]))
            w.writeheader()
            w.writerows(block)
            parts[name]=raw,f.getvalue().encode()
            reviews[193]['record_sha256']=sha(encode(r))
            pins=synthetic_pins(rows,reviews)
            validate(stat_gate.fixed_sample(),rows,reviews,('3.11','3.12','3.13'),trusted=pins)
            with self.assertRaisesRegex(ValueError,'global execution identity'):
                run()


class PilotIntake(unittest.TestCase):
    def test_frozen_selection_and_host_reviews(self):
        import io,json,tempfile
        from outcome_guard import STAGES,encode,sha,projection
        from measured_endpoints import validate_pilot
        from test_outcome_guard import fixture
        root=Path(__file__).resolve().parents[1]
        with patch.object(sys,'path',[str(root/'audit25'),*sys.path]),tempfile.TemporaryDirectory() as td:
            import run
            from verify import IMAGES
            base=Path(td)
            with patch.object(run,'release',base/'release'),patch.object(run,'pkg',base/'release/package'):
                run.extract(run.release)
                plan=run.selection(base/'selected')
            targets=(base/'selected'/run.pilot_csv).read_bytes()
            audit=(base/'selected'/run.audit).read_bytes()
            picks={d['target_id']:d for d in csv.DictReader(io.StringIO(targets.decode('utf-8-sig')))}
            self.assertEqual((len(picks),len(plan)),(12,36))
            # Every installation fails normally: no success-rate filter.
            records=[]
            reviews=[]
            for t,v,p in sorted(plan):
                r=fixture('dependency_resolution_failure')
                r.update({k:picks[t][k] for k in ('target_id','canonical_name','canonical_version',
                                                 'design_weight','size_tier','sampling_cell')})
                r.update(python_version=v,image_digest=IMAGES[v].split('@')[1])
                stages=[]
                r['evidence_manifest']['measurement_tool_error_reasons']=[]
                for name,log in r['evidence_manifest']['stage_logs'].items():
                    eid=t+'-'+v+'-'+name
                    online=name==STAGES[4]
                    log.update(execution_id=eid,stdout='',stderr='conflict' if online else '',
                               audit_status='ok' if online else 'not_applicable',
                               report_parse_status='not_expected_on_nonzero_exit' if online else 'not_applicable')
                    stages.append(dict(stage=name,execution_id=eid,log_sha256=sha(encode(log,True)),
                        host=dict(execution_id=eid,measurement_validity='valid',signals=[])))
                reviews.append(dict(key=[t,v,p],shard='pilot',stages=stages,
                    install='failed',build='not_applicable',import_smoke_test='not_applicable',
                    failure_stage=r['failure_stage'],original_category=r['failure_category'],
                    measurement_validity='valid',production_eligible=True,issues=[],
                    infrastructure_error=False,statistical_endpoint=0))
                records.append(r)

            def evaluate(csv_bytes=targets,audit_bytes=audit):
                raw=b''.join(encode(r)+b'\n' for r in records)
                rows=[projection(r,sha(raw)) for r in records]
                for r,h in zip(records,reviews,strict=True):
                    h['record_sha256']=sha(encode(r))
                pins=synthetic_pins(rows,reviews)
                f=io.StringIO(newline='')
                w=csv.DictWriter(f,fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows(rows)
                export=f.getvalue().encode()
                pins.update(selection=[sha(csv_bytes),sha(audit_bytes)],shards={'pilot':[sha(raw),sha(export)]})
                return validate_pilot(raw,export,csv_bytes,audit_bytes,reviews,trusted=pins)

            result=evaluate()
            self.assertEqual((result['keys'],result['execution_ids'],result['launch_authorized']),(36,180,False))
            with self.assertRaisesRegex(ValueError,'pilot targets'):
                evaluate(csv_bytes=targets+b'\n')
            with self.assertRaisesRegex(ValueError,'pilot selection audit'):
                evaluate(audit_bytes=encode(dict(json.loads(audit),seed=0)))
            for h in reviews[::12]:
                with patch.dict(h['stages'][0]['host'],measurement_validity='INCONCLUSIVE'),self.assertRaisesRegex(ValueError,'stage validity'):
                    evaluate()
            with patch.dict(reviews[0],infrastructure_error=True),self.assertRaisesRegex(ValueError,'endpoint validity'):
                evaluate()
            with patch.dict(records[0],size_tier='altered'),self.assertRaisesRegex(ValueError,'pilot design'):
                evaluate()
            with patch.dict(reviews[0],shard='3.11-0'),self.assertRaisesRegex(ValueError,'host record binding'):
                evaluate()
            with patch.dict(reviews[0],key=reviews[1]['key']),self.assertRaisesRegex(ValueError,'review matrix'):
                evaluate()
            records.pop()
            reviews.pop()
            with self.assertRaisesRegex(ValueError,'review matrix'):
                evaluate()
