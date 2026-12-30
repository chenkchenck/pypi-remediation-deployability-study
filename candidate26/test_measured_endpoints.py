import sys,unittest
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
        cohort=[dict(target_id=str(i),usability_status='usable' if i<383 else 'yanked_release')
                for i in range(385)]
        rows=[dict(target_id=r['target_id'],python_version=v,platform_profile=PLATFORM,
                   install='success') for r in cohort for v in versions]
        reviews=[dict(key=[r['target_id'],r['python_version'],PLATFORM],install='success',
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
