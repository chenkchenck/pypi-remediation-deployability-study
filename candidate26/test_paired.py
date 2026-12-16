import unittest
from paired import plan,identity

class Paired(unittest.TestCase):
    def test_covered(self):
        cases=list(plan())
        self.assertEqual(len(set(name for name,_,_ in cases)),21)
        self.assertEqual(sum(len(stages) for _,_,stages in cases),69)
        for v in ('3.11','3.12','3.13'):
            self.assertEqual(sum(len(s) for _,p,s in cases if p==v),23)

    def test_binding(self):
        r=dict(synthetic=True,admission_probe=True,execution_id='e',container='c',parent='p',anchor='a',
               run_id='2',attempt='1',commit='x',image='i',python_version='3.12',fingerprint='h')
        pins={k:r[k] for k in ('run_id','attempt','commit','image','python_version','fingerprint')}
        seen=set()
        identity(r,pins,seen)
        with self.assertRaisesRegex(ValueError,'reused identity'):
            identity(r,pins,seen)
        for k in [*pins,'synthetic','admission_probe']:
            with self.subTest(field=k),self.assertRaisesRegex(ValueError,'identity'):
                identity(dict(r,**{k:False}),pins,set())
