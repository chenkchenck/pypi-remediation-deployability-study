import sys,unittest,json
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
import test_cold_link
from private_network_review import review,ORDER,ONLINE

class Review(unittest.TestCase):
    def setUp(self):
        f=test_cold_link.Link()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.during()
        f.link.finish(f.row)
        self.image=f.image
        cell=f.s.head['cell']
        pair=f.s.volume['pair_attempt']
        pair.update(schedule='f'*64,status='sealed')
        engines=['a'*32,'b'*32]
        peers=[dict(id=i,daemon=d,image=f.image,started='t') for i,d in zip(pair['ids'],engines)]
        for i,p in enumerate(peers):
            p.update(at=1,confirmed=2,last_live=5,exit_seen=6,checked=7,absent=8,birth=1,pid=42+i,
                     ppid=41,boot='fixture',poll_events=1,state=dict(StartedAt='t',Status='exited',
                     Pid=0,Running=False,Dead=False,Error='',OOMKilled=False,ExitCode=0,FinishedAt='y'))
        n=f.net
        n.update(Labels=dict(stage2=cell),Containers={})
        b=dict(net='net:[2]',host='net:[1]',daemon='net:[2]',routes=[],routes6=[],links=['lo'])
        trace=dict(initial=b,before=b,after=b,final=b,removed=True,status='synthetic-closed',
                   production_eligible=False,id=f.nid,name=n['Name'],admission=n)
        self.v=json.loads(json.dumps(dict(execution_id=cell,private_network=trace,pair_attempt=pair,
            cold_cell=dict(status='synthetic-retired',production_eligible=False,terminal='INCONCLUSIVE',schedule=pair['schedule']),
            cold_schedule_sha256=pair['schedule'],daemon_facts=[dict(engine=e) for e in engines],
            owned_peers=[dict(id=p['id'],daemon=p['daemon'],status='removed') for p in peers],
            upstream=dict(live=dict(id=pair['ids'][1],engine=engines[1],image=f.image,pid=43,started='t')),
            seal_attempt=9,cold_seal=dict(peers=peers))))
        self.rows=dict.fromkeys(ORDER)
        for i,k in enumerate(ONLINE):
            row=json.loads(json.dumps(f.row))
            cid=str(7+i)*64
            row.update(parent={'boot':'fixture'},outer_before={'at':3},closed={'at':4},joined_cell=cell,stage=k,id=cid,container=cid)
            a=row['proxy_during']
            a['client']['id']=cid
            a['members'][cid]=a['members'].pop(f.cid)
            self.rows[k]=row

    def test_controls(self):
        self.assertFalse(review(self.v,self.rows,self.image)['production_eligible'])
        t=self.v['private_network']
        d=self.rows[ONLINE[1]]['proxy_during']
        for obj,k,val,reason in [
            (self.v['upstream']['live'],'started','other','upstream process'),
            (self.v['upstream']['live'],'pid',42,'upstream process'),
            (self.v['upstream']['live'],'engine',self.v['daemon_facts'][0]['engine'],'upstream process'),
            (t,'removed',False,'network closure'),(t['final'],'net','net:[9]','namespace continuity'),
            (t['admission'],'Internal',False,'network admission'),
            (self.v['owned_peers'][1],'status','unconfirmed','peer closure'),
            (self.v['cold_seal']['peers'][0],'started','restarted','proxy runtime'),
            (self.v['cold_seal']['peers'][1],'exit_seen',4,'proxy lifecycle'),
            (self.v['cold_seal']['peers'][0],'poll_events',0,'proxy lifecycle'),
            (self.v['cold_seal']['peers'][1]['state'],'OOMKilled',True,'proxy runtime'),
            (self.rows[ONLINE[1]]['parent'],'boot','different','proxy host'),
            (self.rows[ONLINE[0]],'network_id','a'*64,'client binding'),
            (d,'members',{},'endpoint continuity'),
            (d['client']['host'],'Privileged',True,'endpoint confinement')]:
            with self.subTest(reason=reason):
                old=obj[k]
                obj[k]=val
                try:
                    with self.assertRaisesRegex(ValueError,reason):review(self.v,self.rows,self.image)
                finally:obj[k]=old
