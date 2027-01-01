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
