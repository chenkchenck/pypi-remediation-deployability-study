import concurrent.futures,copy,tempfile,unittest
from pathlib import Path
from trust_model import *

class Trust(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/'spent'
        initialize(self.db)
        self.ref={k:'fixture-'+k for k in FIELDS}
        self.ref.update(scope='synthetic',checks=dict.fromkeys(GATES,'PASS'),issued=10,expires=86410,id='test',
                        events=dict.fromkeys(['memory.events','pids.events','runtime','cleanup'],'observed'))
    def test_binding(self):
        for k in FIELDS+['expires','issued','id']:
            with self.subTest(field=k),self.assertRaisesRegex(ValueError,k):
                simulate(self.db,dict(self.ref,**{k:'wrong'}),self.ref,11)
        self.assertEqual(simulate(self.db,self.ref,self.ref,11),'synthetic-only')
        with self.assertRaisesRegex(ValueError,'replay'):simulate(self.db,self.ref,self.ref,11)
    def test_gate_failure(self):
        for gate in GATES:
            bad=copy.deepcopy(self.ref)
            bad['checks'][gate]='INCONCLUSIVE'
            with self.subTest(gate=gate),self.assertRaisesRegex(ValueError,'gate'):simulate(self.db,bad,self.ref,11)
    def test_required_events(self):
        for key in self.ref['events']:
            bad=copy.deepcopy(self.ref)
            del bad['events'][key]
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'evidence'):simulate(self.db,bad,bad,11)
    def test_scope(self):
        for t in [9,86410]:
            with self.assertRaisesRegex(ValueError,'expired'):simulate(self.db,self.ref,self.ref,t)
        with self.assertRaisesRegex(ValueError,'schema'):simulate(self.db,dict(self.ref,GO=True),self.ref,11)
        with self.assertRaisesRegex(ValueError,'production disabled'):simulate(self.db,dict(self.ref,scope='production'),self.ref,11)
        with self.assertRaises(PermissionError):production(self.ref)
    def test_race(self):
        def consume(i):
            try:return simulate(self.db,self.ref,self.ref,11)
            except ValueError as e:return str(e)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            self.assertCountEqual(pool.map(consume,range(8)),['synthetic-only']+['replay']*7)
