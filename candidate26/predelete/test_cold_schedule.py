import os,sys,unittest,json
from pathlib import Path
from unittest.mock import patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
import diskprobe
from cold_schedule import Schedule,CONFIG,ORDER,ONLINE
from request_window import FIELDS


def setup(v):
    image=CONFIG[v]
    cell='c'*32
    volume=dict(execution_id=cell,volume_guard=dict(binding=dict(execution=cell)),
                key=['synthetic-private',image,'linux/amd64'],records=[],fingerprint=diskprobe.fingerprint)
    return volume,image


def retire(s,r,rec):
    row=dict(r,outer_before={'at':1},id=rec['container'],removed=True,group_removed=True,anchor_final='fixture',
                  anchor_before='fixture',closed='fixture',inner_closed='fixture',disk_after='fixture',
                  journal='fixture',verdict='fixture')
    if r['stage'] in ONLINE:
        from cold_schedule import canonical,digest
        s.volume['cold_outputs']={'fixture':r['execution_id']}
        with unittest.TestCase().assertRaisesRegex(ValueError,'missing cold capture'):
            s.retire(json.dumps(row).encode(),None)
        row['cold_output_sha256']=digest(canonical(s.volume['cold_outputs']))
    if r['stage']=='offline_byte_probe':
        from cold_control import CLIENTS
        from onefile import pinned
        row['stdout']=json.dumps(dict(synthetic=True,production_eligible=False,uid=65534,readonly=True,
            python=CLIENTS[r['python_version']][0],sha256=pinned(False)[2],write_errno=[30,30]))
    payload=json.dumps(row).encode()
    with patch('receipt_diagnostics.before_next',side_effect=ValueError('callback missing')):
        with unittest.TestCase().assertRaisesRegex(ValueError,'callback missing'):
            s.retire(payload,None)
    with patch('receipt_diagnostics.before_next',return_value={'at':1}) as gate:
        s.retire(payload,None)
        gate.assert_called_once()


@patch.dict(os.environ,FIXTURE_PYTHON='3.13',GITHUB_RUN_ID='123',GITHUB_SHA='a'*40,GITHUB_RUN_ATTEMPT='1')
class Scheduled(unittest.TestCase):
    def test_all(self):
        for v in CONFIG:
            with self.subTest(version=v),patch.dict(os.environ,FIXTURE_PYTHON=v):
                volume,image=setup(v)
                plan=Schedule(volume,image)
                for i,stage in enumerate(ORDER):
                    if i==6:
                        from unittest.mock import Mock
                        with self.assertRaisesRegex(ValueError,'missing sealed handoff'):
                            diskprobe.reserve(volume,stage,image,schedule=plan,script=plan.argv[stage][1:])
                        plan.handoff=Mock()
                    r,rec=diskprobe.reserve(volume,stage,image,schedule=plan,script=plan.argv[stage][1:])
                    if stage in ONLINE:
                        self.assertEqual({k:r[k] for k in FIELDS},plan.doc['bindings'][ONLINE.index(stage)])
                    rec.update(removed=True,container=f'{i+1:064x}')
                    retire(plan,r,rec)
                plan.verify(volume,image)
                self.assertEqual(plan.cursor,10)
                self.assertEqual(plan.handoff.check.call_count,4)
                with self.assertRaisesRegex(ValueError,'stage command'):
                    diskprobe.reserve(volume,ORDER[0],image,schedule=plan,script=plan.argv[ORDER[0]][1:])

    def test_before_execution(self):
        volume,image=setup('3.13')
        with self.assertRaisesRegex(ValueError,'volume identity'):Schedule(volume,CONFIG['3.11'])
        s=Schedule(volume,image)
        def start(i=0):
            return diskprobe.reserve(volume,ORDER[i],image,schedule=s,script=s.argv[ORDER[i]][1:])
        with self.assertRaisesRegex(ValueError,'schedule required'):diskprobe.reserve(volume,ORDER[0],image)
        with self.assertRaisesRegex(ValueError,'stage command'):start(1)
        for key,value in [('GITHUB_RUN_ID','456'),('GITHUB_SHA','b'*40),('GITHUB_RUN_ATTEMPT','2')]:
            with patch.dict(os.environ,{key:value}),self.assertRaises(ValueError):start()
        with self.assertRaisesRegex(ValueError,'stage command'):
            diskprobe.reserve(volume,ORDER[0],image,schedule=s,script=['python','-V'])
        with patch.dict(s.doc['bindings'][0],execution_id='a'*32),self.assertRaisesRegex(ValueError,'schedule drift'):start()
        self.assertFalse(volume['records'])
        r,rec=start()
        with self.assertRaisesRegex(ValueError,'stage history'):start(1)
        rec.update(removed=True,container='a'*64)
        with self.assertRaisesRegex(ValueError,'stage history'):start(1)
        retire(s,r,rec)
        with patch.dict(rec,execution_id='0'*32),self.assertRaisesRegex(ValueError,'stage history'):start(1)
        r,rec=start(1)
        rec.update(removed=True,container='a'*64)
        retire(s,r,rec)
        with self.assertRaisesRegex(ValueError,'stage history'):start(2)

    def test_pair_routing(self):
        from contextlib import nullcontext
        from unittest.mock import Mock
        for failure in ('same','pid','restart','retirement','exit','premature','residual','seal',None):
            with self.subTest(failure=failure):
                volume,image=setup('3.13')
                s=Schedule(volume,image)
                def run(name,argv):
                    if failure=='retirement' and name in ONLINE:return
                    r,rec=diskprobe.reserve(volume,name,image,schedule=s,script=argv)
                    rec.update(removed=True,container=f'{s.cursor:064x}')
                    retire(s,r,rec)
                for name in ORDER[:4]:run(name,s.argv[name][1:])
                windows=Mock(index=0)
                windows.phase.side_effect=lambda doc,identity:nullcontext()
                ids=['a'*64,'b'*64]
                volume['upstream']={'live':dict(id=ids[1],engine=1,image=image,
                     started='new' if failure=='restart' else 't',pid=22 if failure=='pid' else 21)}
                commands=[Mock(),Mock()]
                def watch(cmd,cid,image):
                    i=ids.index(cid)
                    return nullcontext(dict(id=cid,daemon=0 if failure=='same' else i,pid=20+i,started='t',image=image))
                collect=Mock(return_value=(dict(proxy_id=ids[0],proxy_removed=failure=='premature'),[]))
                remove=Mock()
                with patch('proxy_lifetime.monitor',watch),patch('proxy_lifetime.release') as release, \
                     patch('proxy_lifetime.removed') as removed,patch('proxy_lifetime.validate') as validate, \
                     patch.object(s,'seal_outputs') as seal:
                    if failure=='exit':release.side_effect=ValueError('exit')
                    if failure=='residual':removed.side_effect=ValueError('residual')
                    if failure=='seal':seal.side_effect=ValueError('seal')
                    def start():s.run_pair(windows,commands,ids,run,collect,remove)
                    with self.assertRaisesRegex(ValueError,'prefix not retired'):start()
                    volume['prefix_attempt']=dict(schedule=s.pin,status='retired')
                    if failure:
                        reason={'pid':'upstream process','restart':'upstream process','same':'distinct proxy','retirement':'unretired'}.get(failure,failure)
                        with self.assertRaisesRegex(ValueError,reason):start()
                        if failure in ('pid','restart'):
                            windows.phase.assert_not_called()
                            collect.assert_not_called()
                        self.assertEqual(volume['pair_attempt']['status'],'incomplete')
                        with self.assertRaisesRegex(ValueError,'pair order'):start()
                        if failure!='seal':seal.assert_not_called()
                        if failure in ('same','retirement','exit'):collect.assert_not_called()
                        self.assertIsNone(s.handoff)
                    else:
                        start()
                        self.assertEqual([windows.phase.call_count,remove.call_count,removed.call_count,
                                          validate.call_count,seal.call_count],[2,2,2,2,1])
                        self.assertTrue(seal.call_args.args[1]["proxy_removed"])
                        self.assertEqual(s.cursor,6)
