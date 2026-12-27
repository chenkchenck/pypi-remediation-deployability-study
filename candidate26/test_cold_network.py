import copy,unittest
from unittest.mock import patch
from cold_sidecar import manifest,attachment,client_command
from proxy_contract import network_name
from rehearsal import IMAGES
from cell26 import _execute
import test_proxy_contract

class ColdNetwork(unittest.TestCase):
    def setup_pair(self,v):
        base=test_proxy_contract.Proxy()
        base.setUp()
        ids=[dict(target_id='synthetic-'+'e'*32,stage=s,run_id='123',python_version=v,execution_id=k*32)
             for s,k in zip(('dependency_resolution','dependency_acquisition'),'ab')]
        doc=manifest('e'*32,ids)
        rows=[dict(base.r,**item,attempt='1',cold_manifest=doc,production_eligible=False) for item in ids]
        for row in rows:row['image']=IMAGES[v]
        base.p.update(RestartCount=0)
        base.p['State'].update(Paused=False,Restarting=False,StartedAt='initial')
        return base,rows

    def test_three_images(self):
        for v in IMAGES:
            b,rows=self.setup_pair(v)
            anchor=attachment(rows[0],b.net,b.p,b.t)
            self.assertEqual(anchor,attachment(rows[1],b.net,b.p,b.t))
            for i,r in enumerate(rows):
                cmd=client_command(r)
                self.assertIn('--only-binary=:all:',cmd)
                self.assertEqual(cmd[-1],'/mnt/cache/consumer-1-py3-none-any.whl')
                if not i:self.assertIn('/mnt/stage2_report/pip_report.json',cmd)
                self.assertIn('download' if i else '--dry-run',cmd)
                with patch('cell26.cmd') as docker:
                    with self.assertRaisesRegex(ValueError,'cold launch'):
                        _execute(None,r,cmd+['--extra-index-url'],network_name(r),'parent')
                    docker.assert_not_called()

    def test_reject(self):
        b,(a,r)=self.setup_pair('3.12')
        for change in [dict(onefile_probe=True),dict(joined_cell='e'*32),dict(attempt='2'),
                       dict(production_eligible=True),dict(stage=a['stage']),dict(run_id='other'),
                       dict(image=IMAGES['3.13']),dict(proxy_ip='127.0.0.1')]:
            with self.subTest(change=change),self.assertRaises(ValueError):
                client_command(dict(r,**change))
        with self.assertRaisesRegex(ValueError,'cold lifecycle'):
            attachment(r,b.net,dict(b.p,RestartCount=1),b.t)
        t=copy.deepcopy(b.t)
        t['NetworkSettings']['Networks'][network_name(r)]['EndpointID']='f'*64
        with self.assertRaisesRegex(ValueError,'cold endpoint'):
            attachment(r,b.net,b.p,t)

    def test_pinned_phase_and_client(self):
        from cold_control import transfer_phase
        from cold_review import check_client
        for version,full,pip,phase in [('3.11','3.11.18','24.0',0),('3.12','3.12.16','25.0.1',0),
                                      ('3.13','3.13.18','26.2.2',1)]:
            self.assertEqual([transfer_phase(version,i) for i in range(3)],[0,0,phase])
            env=dict(python_version=version,python_full_version=full,implementation_version=full)
            doc=dict(pip_version=pip,environment=env)
            check_client(doc,version)
            for change in [dict(pip_version='other'),dict(environment=dict(env,python_full_version='3.12.14')),
                           dict(environment=dict(env,implementation_version='other'))]:
                with self.assertRaisesRegex(ValueError,'cold client version'):
                    check_client(doc|change,version)
        with self.assertRaisesRegex(ValueError,'cold client'):
            transfer_phase('3.14',2)

    def test_wrong_phase_denied_before_network(self):
        from cold_control import WindowControl
        from request_window import BOUND
        from unittest.mock import Mock
        for v,wrong in [('3.11',1),('3.12',1),('3.13',0)]:
            _,rows=self.setup_pair(v)
            ids=rows[0]['cold_manifest']['bindings']
            get=Mock()
            transport=WindowControl(ids,get,Mock(),1000000)
            transport.step=2
            token=BOUND.set(Mock(ctx=ids[wrong]))
            try:
                with self.assertRaisesRegex(ValueError,'wrong window'):
                    transport.open(Mock(),timeout=10)
                get.assert_not_called()
                self.assertEqual(transport.step,-1)
            finally:
                BOUND.reset(token)
