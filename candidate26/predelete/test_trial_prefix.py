"""Synthetic filesystem plus real scheduling. Docker, cgroup and receipt replay simulated."""
import os,json,sys,tempfile,unittest
from unittest.mock import patch
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
import trial,diskprobe
from test_cold_schedule import setup
from cold_schedule import Schedule,ORDER
from cold_target import NAME,build

class Prefix(unittest.TestCase):
    def setUp(self):
        env=patch.dict(os.environ,FIXTURE_PYTHON="3.12",GITHUB_RUN_ID="123",GITHUB_SHA="a"*40,GITHUB_RUN_ATTEMPT="1")
        env.start()
        self.addCleanup(env.stop)
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        for folder in ('cache','offline_cache'):(self.root/folder).mkdir()
        volume,image=setup('3.12')
        volume.update(synthetic=True,production_eligible=False)
        self.s=Schedule(volume,image)
        self.retained={}
        self.trace=[]
        for p in (patch.object(trial,'base',self.root/'stage2abcdefgh'),patch.object(trial,'out',self.root),patch.object(diskprobe,'point',return_value={})):
            p.start()
            self.addCleanup(p.stop)

    def run_prefix(self):
        return trial.cold_prefix(self.s,self.root,None,None,self.trace.append,[],None,self.retained)

    def test_preload(self):
        (self.root/'offline_cache'/'foreign').touch()
        with self.assertRaisesRegex(ValueError,'fixture inputs'):self.run_prefix()
        self.assertEqual(self.trace,[])
        self.assertFalse((self.root/'cache'/NAME).exists())

    def test_real_reservation_before_docker(self):
        with patch.object(trial,'cmd',side_effect=RuntimeError('stop before create')) as cmd:
            with self.assertRaisesRegex(RuntimeError,'stop before create'):self.run_prefix()
        self.assertEqual(cmd.call_count,1)
        args=cmd.call_args.args
        self.assertIn('--network=none',args)
        self.assertIn('--read-only',args)
        self.assertEqual(self.s.volume['records'][0]['execution_id'],self.s.ids[ORDER[0]])
        self.assertEqual(self.s.volume['prefix_attempt']['status'],'incomplete')
        with self.assertRaisesRegex(ValueError,'stage history'):self.run_prefix()

    def fake(self,name,script,image,child,expected,barrier,env,previous,anchor,root,volume,*,schedule):
        self.assertEqual(previous, schedule.retired[-1][2] if schedule.retired else None)
        row,rec=diskprobe.reserve(volume,name,image,schedule=schedule,script=script)
        rec.update(removed=True,container=f'{schedule.cursor:064x}')
        row.update(id=rec['container'],removed=True,group_removed=True,anchor_before='test',
            anchor_final='test',outer_before={'at':1},closed=True,inner_closed=True,
            disk_after=True,journal=True,verdict='synthetic')
        trial.save(name+'.json',row)
        return json.dumps(row).encode()

    def test_prefix(self):
        with patch.object(trial,'trial',self.fake),patch('receipt_diagnostics.before_next',return_value={'at':2}):
            self.assertEqual(self.run_prefix(),{'at':2})
        self.assertEqual(list(self.retained),ORDER[:4])
        self.assertEqual((self.root/'cache'/NAME).read_bytes(),build())
        self.assertEqual(self.s.volume['prefix_attempt']['status'],'retired')
        self.assertEqual(self.trace,[k+':'+v for k in ORDER[:4] for v in ('create','removed')])

    def test_absent_callback(self):
        with patch.object(trial,'trial',self.fake),patch('receipt_diagnostics.before_next',side_effect=ValueError('missing callback')):
            with self.assertRaisesRegex(ValueError,'missing callback'):self.run_prefix()
        self.assertEqual(self.trace,[ORDER[0]+':create'])
        self.assertEqual(self.s.volume['prefix_attempt']['status'],'incomplete')

    def test_cold_client_admission(self):
        from cold_link import PrivateLink
        from transfer_host import Windows
        from request_window import canonical
        from unittest.mock import Mock
        with patch.object(trial,'trial',self.fake),patch('receipt_diagnostics.before_next',return_value={'at':2}):
            self.run_prefix()
        for name in ('handoff/control','handoff/requests','handoff/responses','report'):
            (self.root/name).mkdir(parents=True)
        windows=Windows(self.root,self.s.doc)
        (windows.control/'context').write_bytes(canonical(dict(self.s.doc['bindings'][0],active=True,
                                                               window_start_utc='2026-01-01T00:00:00Z')))
        with patch.object(trial,'cmd',side_effect=RuntimeError('before client create')) as cmd:
            link=PrivateLink(cmd,self.root,self.root/'src',self.s,windows,'e'*64,'f'*64,[])
            def pair(w,commands,ids,execute,collect,remove):
                self.s.volume['pair_attempt']=dict(status='incomplete',ids=ids)
                execute(ORDER[4],self.s.argv[ORDER[4]][1:])
            def run():
                trial.cold_clients(link,Mock(),'d'*64,None,None,self.trace.append,[],None,self.retained,Mock(),Mock())
            with patch.object(self.s,'run_pair',side_effect=pair),patch.object(link,'observe',return_value={}):
                original=self.root/(ORDER[3]+'.json')
                original.write_bytes(self.retained[ORDER[3]]+b' ')
                with self.assertRaisesRegex(ValueError,'retained stage drift'):run()
                cmd.assert_not_called()
                original.write_bytes(self.retained[ORDER[3]])
                with self.assertRaisesRegex(RuntimeError,'before client create'):run()
            args=cmd.call_args.args
            self.assertIn('--network='+link.name,args)
            self.assertIn('--dns=127.0.0.1',args)
            self.assertIn('--dry-run',args)
            self.assertIn('--only-binary=:all:',args)
            self.assertFalse(any('/mnt/offline_cache' in arg for arg in args))
            self.assertEqual(self.s.volume['records'][-1]['execution_id'],self.s.ids[ORDER[4]])
