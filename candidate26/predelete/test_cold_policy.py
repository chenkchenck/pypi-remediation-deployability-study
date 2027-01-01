"""Hand-built nft JSON controls only. Never apply a ruleset."""
import sys,unittest
from pathlib import Path
from unittest.mock import Mock
sys.path.append(str(Path(__file__).resolve().parents[1]))
from cold_policy import validate,finish
import test_cold_upstream

def fixture():
    objects=[dict(metainfo={}),dict(table=dict(name='stage2_egress',family='inet',handle=1))]
    for hook in ('input','forward'):
        base=dict(family='inet',table='stage2_egress')
        objects.append(dict(chain=dict(base,handle=len(objects),name=hook,hook=hook,
                                       type='filter',prio=-10,policy='accept')))
        for ip in (['151.101.0.223','151.101.1.63',None] if hook=='forward' else [None]):
            expr=[{'match':{'op':'==','left':{'meta':{'key':'iifname'}},'right':'docker0'}}]
            if ip:
                for proto,field,val in [('ip','daddr',ip),('tcp','dport',443)]:
                    expr.append({'match':{'op':'==','left':{'payload':{'protocol':proto,'field':field}},'right':val}})
            expr.append({'accept' if ip else 'drop':None})
            objects.append(dict(rule=dict(base,chain=hook,handle=len(objects),expr=expr)))
    return dict(namespace='net:[1]',table=dict(nftables=objects))

class Policy(unittest.TestCase):
    def setUp(self):
        self.case=test_cold_upstream.Upstream()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.worker=self.case.worker
    def test_absent(self):
        self.worker.read_policy=None
        with self.assertRaisesRegex(ValueError,'missing host policy'):self.case.launch()
        self.assertFalse(hasattr(self.worker,'argv'))
    def test_boundaries(self):
        for change in ['host','policy','port','ip','device','order','table','namespace','hook']:
            with self.subTest(change=change):
                f=fixture()
                objects=f['table']['nftables']
                first=objects[5]['rule']['expr']
                if change=='host':objects[3]['rule']['expr'][-1]={'accept':None}
                if change=='policy':objects.pop()
                if change=='port':first[2]['match']['right']=53
                if change=='ip':first[1]['match']['right']='10.0.0.1'
                if change=='device':first[0]['match']['right']='other'
                if change=='order':objects[5],objects[-1]=objects[-1],objects[5]
                if change=='table':objects[1]['table']['flags']=['dormant']
                if change=='namespace':f['namespace']='net:[2]'
                if change=='hook':objects[4]['chain']['prio']=20
                self.worker.read_policy=Mock(return_value=f)
                with self.assertRaisesRegex(ValueError,'egress boundary|policy table|wrong firewall namespace|policy hook'):
                    self.case.launch()
                self.assertFalse(hasattr(self.worker,'argv'))
                last=self.case.schedule.volume['upstream']['policy_observations'][-1]
                self.assertEqual(last['status'],'incomplete')
                self.assertEqual(last['policy'],f)
    def test_replaced_before_start(self):
        altered=fixture()
        altered['table']['nftables'][1]['table']['handle']=123
        self.worker.read_policy=Mock(side_effect=[fixture(),altered])
        with self.assertRaisesRegex(ValueError,'prestart firewall drift'):self.case.launch()
        self.assertFalse(self.worker.started)
    def test_final(self):
        self.case.launch()
        volume=self.case.schedule.volume
        with self.assertRaisesRegex(ValueError,'upstream bridge scope'):finish(self.worker,self.worker.id,volume)
        self.worker.started=False
        finish(self.worker,self.worker.id,volume)
        altered=fixture()
        altered['table']['nftables'][1]['table']['handle']=123
        self.worker.read_policy=Mock(return_value=altered)
        with self.assertRaisesRegex(ValueError,'firewall drift'):finish(self.worker,self.worker.id,volume)

    def test_archived_history(self):
        from cold_policy import replay
        self.case.launch()
        volume=self.case.schedule.volume
        self.worker.started=False
        finish(self.worker,self.worker.id,volume)
        args=(volume['upstream'],self.worker.id,self.worker.cid,'net:[1]')
        replay(*args)
        del volume['upstream']['policy_observations'][1]
        with self.assertRaisesRegex(ValueError,'policy observation history'):replay(*args)

    def test_reconnected_endpoint(self):
        import json
        worker=self.worker
        seen=[]
        def changed(*args):
            raw=worker(*args)
            if worker.started and args[:2]==('network','inspect'):
                seen.append(True)
                if len(seen)==2:
                    obj=json.loads(raw)
                    obj[0]['Containers'][worker.cid]['EndpointID']='replacement'
                    return json.dumps(obj)
            return raw
        changed.resolve_public=worker.resolve_public
        changed.read_policy=worker.read_policy
        changed.id=worker.id
        self.case.worker=changed
        with self.assertRaisesRegex(ValueError,'bridge endpoint drift'):
            self.case.launch()
        self.assertEqual(len(seen),2)
        last=self.case.schedule.volume['upstream']['policy_observations'][-1]
        self.assertEqual(last['status'],'incomplete')
        self.assertEqual(last['bridge']['endpoint']['EndpointID'],'replacement')

    def test_archive_endpoint_swap(self):
        from unittest.mock import patch
        from cold_policy import replay
        self.case.launch()
        volume=self.case.schedule.volume
        self.worker.started=False
        finish(self.worker,self.worker.id,volume)
        audit=volume['upstream']
        args=(audit,self.worker.id,self.worker.cid,'net:[1]')
        replay(*args)
        bridge=audit['live']['networks']['bridge']
        for field,val in [('EndpointID','other'),('IPAddress','172.17.0.4'),('IPPrefixLen',24),
                          ('GlobalIPv6Address','2001:db8::2')]:
            with self.subTest(field=field),patch.dict(bridge,{field:val}):
                with self.assertRaisesRegex(ValueError,'bridge endpoint drift'):
                    replay(*args)
        with patch.dict(audit['live']['networks'],{'extra':{}}):
            with self.assertRaisesRegex(ValueError,'bridge endpoint drift'):
                replay(*args)
        del audit['policy_observations'][2]['bridge']['endpoint']
        with self.assertRaisesRegex(ValueError,'bridge endpoint drift'):
            replay(*args)
