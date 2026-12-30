import sys,unittest
from pathlib import Path
from unittest.mock import patch
from measured_endpoints import PLATFORM,validate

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
            validate(cohort,rows,reviews,versions)
            for bad in (reviews[:-1],reviews+[reviews[0]],reviews[:-1]+[reviews[0]]):
                with self.assertRaisesRegex(ValueError,'review matrix'):
                    validate(cohort,rows,bad,versions)
            for i in (0,-1):
                for k,v in [('production_eligible',False),('issues',['monitor']),
                            ('measurement_validity','INCONCLUSIVE'),('infrastructure_error',True),
                            ('statistical_endpoint',None),('statistical_endpoint',True),('install','failed')]:
                    with self.subTest(i=i,k=k),patch.dict(reviews[i],{k:v}),self.assertRaisesRegex(
                            ValueError,'endpoint disagreement' if k in ('statistical_endpoint','install') else 'endpoint validity'):
                        validate(cohort,rows,reviews,versions)
