import json,sys,unittest
from pathlib import Path
from hashlib import sha256
sys.path.append(str(Path(__file__).resolve().parents[1]))
from delayed_review import context,match,KEYS

class Delayed(unittest.TestCase):
    def setUp(self):
        self.row=dict({k:k for k in KEYS},start={'group':[31,92],'end':10},released=20,
                      state={'OOMKilled':False})
        self.resource=dict(delete_begin_ns=30,leaf_tail_peak_bytes=4096,retained_parent_peak_bytes=8192,
                           events={'memory.events':{'oom':0,'oom_kill':0,'low':0,'high':0,'max':0,'oom_group_kill':0,'sock_throttled':0},'pids.events':{'max':0}})
        self.doc=dict(context=context(self.row,b'stage'),reader_exit=0,page=4096,scope='synthetic-only',
                      armed_ns=15,joined_ns=90,reader='BOUND 25\nFINAL 25 1 1 0 0 0 1 2 0 0 0 1 1 0 0 0 32 89 43 92 0 0 0 0 0\n')
    def verify(self,pin=None,**changes):
        payload=json.dumps(dict(self.doc,**changes)).encode()
        return match(self.row,b'stage',self.resource,payload,pin or sha256(payload).hexdigest())
    def test_projection(self):
        self.assertEqual(self.verify(),25)
        with self.assertRaisesRegex(ValueError,'independent pin'):self.verify('0'*64)
        for field in self.doc['context']:
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'stage identity'):
                self.verify(context=dict(self.doc['context'],**{field:'different'}))
    def test_no_upgrade(self):
        for changes,why in [({'scope':'production'},'stage identity'),({'reader_exit':False},'reader state'),
                            ({'joined_ns':88},'window'),({'armed_ns':21},'window')]:
            with self.assertRaisesRegex(ValueError,why):self.verify(**changes)
        for i,v,why in [(0,99,'inventory'),(2,2,'inventory'),(3,1,'PID'),(6,0,'inventory'),
                        (7,3,'peak'),(8,1,'OOM'),(10,1,'inventory'),(11,0,'inventory'),
                        (16,29,'window'),(17,31,'window'),(18,29,'PID release'),(18,91,'PID release'),
                        (19,93,'kernel leaf'),*((j,1,'released memory') for j in range(20,25))]:
            head,tail=self.doc['reader'].splitlines()
            values=tail.split()
            values[1+i]=str(v)
            with self.subTest(index=i),self.assertRaisesRegex(ValueError,why):
                self.verify(reader=head+'\n'+' '.join(values))
