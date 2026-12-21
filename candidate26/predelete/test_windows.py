from copy import deepcopy
import unittest
from ancestry import CASES,verify_windows

def synthetic(cases=CASES):
    def trace(begin,checks):
        return dict(before={'synthetic':True},after={'synthetic':True},begin=begin,
                    checks=checks,end=checks[-1][1],production_eligible=False)
    outer=[['load',2]]
    rows=[]
    for index,case in enumerate(cases):
        t=100*(index+1)
        outer.extend([[case+':create',t],[case+':release',t+4],[case+':removed',t+9]])
        rows.append(dict(stage=case,id=str(index),synthetic=True,production=False,removed=True,
                         peer=trace(t+1,[['release',t+5],['close',t+8]]),
                         start=dict(begin=t+2,end=t+3),released=t+6,checked=t+7))
    outer.append(['close',100*(len(cases)+1)])
    return trace(1,outer),rows

class Windows(unittest.TestCase):
    def test_control(self):
        self.assertEqual(verify_windows(*synthetic()),dict(windows=5,terminal='INCONCLUSIVE',production_eligible=False))
    def test_seven(self):
        from ancestry import expected_cases
        from offline_plan import STAGES
        mode='--offline-seven'
        cases=expected_cases(mode)
        self.assertEqual(list(cases),STAGES)
        outer,rows=synthetic(cases)
        self.assertEqual(verify_windows(outer,rows,mode)['windows'],7)
        with self.assertRaisesRegex(ValueError,'checkpoint inventory'):verify_windows(outer,rows)
        with self.assertRaisesRegex(ValueError,'checkpoint inventory'):verify_windows(*synthetic(),mode)
        with self.assertRaisesRegex(ValueError,'unknown case mode'):verify_windows(outer,rows,'auto')
        for i in range(7):
            bad=deepcopy(rows)
            bad[i]['id']=bad[(i+1)%7]['id']
            for altered in (bad,rows[:i]+rows[i+1:],rows[::-1]):
                with self.assertRaisesRegex(ValueError,'case inventory'):verify_windows(outer,altered,mode)

    def test_all_omissions(self):
        outer,rows=synthetic()
        for i in range(len(outer['checks'])):
            bad=deepcopy(outer)
            bad['checks'].pop(i)
            with self.assertRaisesRegex(ValueError,'checkpoint inventory'):verify_windows(bad,rows)
    def test_failed_release(self):
        for i in range(5):
            for key,value,msg in [('removed',False,'case scope'),('production',True,'case scope'),
                                  ('released',100*(i+1)+4,'release window')]:
                outer,rows=synthetic()
                rows[i][key]=value
                with self.assertRaisesRegex(ValueError,msg):verify_windows(outer,rows)
            outer,rows=synthetic()
            rows[i]['peer']['before']['synthetic']=False
            rows[i]['peer']['after']['synthetic']=False
            with self.assertRaisesRegex(ValueError,'manager changed'):verify_windows(outer,rows)
    def test_incomplete(self):
        outer,rows=synthetic()
        del outer['end']
        with self.assertRaisesRegex(ValueError,'watch incomplete'):verify_windows(outer,rows)

    def test_supervisor_requires_closed_trace(self):
        import private,json,tempfile
        from pathlib import Path
        from contextlib import contextmanager
        from unittest.mock import patch
        for fault in ('none','outer','case','release'):
            trace,rows=synthetic()
            end=trace.pop('end')
            @contextmanager
            def observe(*args):
                yield lambda stage:None
                if fault!='outer':trace['end']=end
            def exercise(*args):
                self.assertNotIn('end',trace)
                if fault=='case':rows.pop()
                if fault=='release':rows[0]['released']=101
                return {r['stage']:json.dumps(r).encode() for r in rows}
            with tempfile.TemporaryDirectory() as tmp,patch.object(private,'observe_peer',observe),patch.object(private,'imports'),patch.object(private,'flags',return_value=[]):
                base=Path(tmp)
                (base/'out').mkdir()
                proof=base/'out/windows'
                if fault=='none':
                    private.run_checked(base,None,{},trace,exercise)
                    self.assertEqual(json.loads(proof.read_bytes()),dict(windows=5,terminal='INCONCLUSIVE',production_eligible=False))
                else:
                    reason=dict(outer='watch incomplete',case='incomplete exercise',release='release window')[fault]
                    with self.assertRaisesRegex(ValueError,reason):
                        private.run_checked(base,None,{},trace,exercise)
                    self.assertFalse(proof.exists())
