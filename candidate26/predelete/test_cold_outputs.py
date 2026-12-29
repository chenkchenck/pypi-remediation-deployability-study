"""Verify that a collector cannot substitute evidence after a host retirement."""
import sys,unittest
from pathlib import Path
from types import SimpleNamespace
from copy import deepcopy
sys.path.append(str(Path(__file__).resolve().parents[1]))
from cold_schedule import Schedule,ONLINE,canonical,digest

class ClientIdentity(unittest.TestCase):
    def setUp(self):
        s=self.s=SimpleNamespace(retired=[None]*4,client_receipts=[],doc={'bindings':[]})
        self.cell=dict(proxy_id='a'*64,proxy_ip='172.30.0.2',records=[])
        for i,name in enumerate(ONLINE):
            cid=str(i+1)*64
            ident=dict(execution_id=cid[:32],stage=name)
            s.doc['bindings'].append(ident)
            r=dict(ident,container=cid,proxy_id=self.cell['proxy_id'],proxy_ip=self.cell['proxy_ip'],
                   context=dict(ident),state=dict(ExitCode=0,OOMKilled=False),
                   proxy_during=dict(client=dict(id=cid,address='172.30.0.'+str(i+3))))
            self.cell['records'].append(r)
            data=canonical(dict(r,id=cid))
            s.client_receipts.append(data)
            s.retired.append((cid,digest(data)))
        Schedule.bind_clients(s,self.cell)

    def test_mixed(self):
        for i in range(2):
            for key,reason in [('state','state'),('context','context'),('proxy_during','proxy_during'),
                               ('container','identity'),('execution_id','identity')]:
                c=deepcopy(self.cell)
                c['records'][i][key]={}
                with self.subTest(i=i,key=key),self.assertRaisesRegex(ValueError,'retired client '+reason):
                    Schedule.bind_clients(self.s,c)

    def test_replaced_bytes(self):
        self.s.client_receipts.reverse()
        with self.assertRaisesRegex(ValueError,'retired client bytes'):Schedule.bind_clients(self.s,self.cell)

    def test_missing(self):
        self.cell['records'].pop()
        with self.assertRaisesRegex(ValueError,'client count'):Schedule.bind_clients(self.s,self.cell)
