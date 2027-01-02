"""Synthetic clocks only. No real sleeping, daemons or production permissions."""
import json,sys,time,unittest,os,tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch,Mock
sys.path.append(str(Path(__file__).resolve().parents[1]))
import cell_window as w
import trial,teardown_trial,host_reader

class Window(unittest.TestCase):
    def setUp(self):
        self.start=w.NS
        self.plan=w.plan(self.start)
        self.files={'peer':dict(begin=self.start+1,end=self.start+1891*w.NS),
                    'anchor':dict(command=w.ANCHOR_CMD)}
        t=self.start
        for name in w.ORDER:
            t+=9*w.NS
            self.files[name+'.json']=dict(stage=name,anchor_before=self.files['anchor'].copy(),start=dict(begin=t-5),released=t,release_attempt_ns=t,
                checked=t+180*w.NS,stage_seconds=180)
            self.files['late-'+name+'.json']=dict(stage=name,bound_ns=t-1,observer_seconds=w.READER,cell_start_ns=self.start)
            t+=180*w.NS
        self.release=t+45*w.NS
        for name in w.ORDER:self.files['late-'+name+'.json']['cell_released_ns']=self.release
    def replay(self):
        w.review(self.plan,self.files.__getitem__,self.release)
    def test_full_slots(self):
        self.assertEqual(len(w.ORDER),10)
        self.assertEqual(w.ORDER[6],'offline_byte_probe')
        self.assertGreater(self.release-self.start,240*w.NS)
        self.assertGreater(w.READER,w.CELL)
        self.assertGreater(w.ANCHOR,w.CELL)
        self.replay()
    def test_no_rebase(self):
        for i,name in enumerate(w.ORDER):
            latest=self.start+(w.SETUP_AND_CONTROL+i*180)*w.NS
            w.admit(self.start,name,latest)
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'insufficient observation window'):
                w.admit(self.start,name,latest+1)
        with self.assertRaisesRegex(ValueError,'cold release clock'):
            w.admit(self.start,w.ORDER[0],self.start-1)
    def test_truncated_observer_or_payload(self):
        for name in w.ORDER:
            for prefix,key,value in [('late-','observer_seconds',230),('','stage_seconds',179),
                                    ('late-','cell_released_ns',self.release-1),('late-','cell_start_ns',self.start+1)]:
                row=self.files[prefix+name+'.json']
                with self.subTest(name=name,key=key),patch.dict(row,{key:value}),self.assertRaisesRegex(ValueError,'cold stage clock'):
                    self.replay()
    def test_peer_window(self):
        for k,v in [('begin',self.start-1),('end',self.release+1),('end',self.start+40*w.NS)]:
            with patch.dict(self.files['peer'],{k:v}),self.assertRaisesRegex(ValueError,'cold supervisor clock'):
                self.replay()
        with patch.dict(self.files['anchor'],command=['python']),self.assertRaisesRegex(ValueError,'cold anchor'):
            self.replay()
    def test_policy_replacement(self):
        for k,v in [('stage_seconds',179),('observer_seconds',230),('deadline_ns',10**16),
                    ('production_eligible',0),('order',list(reversed(w.ORDER)))]:
            with patch.dict(self.plan,{k:v}),self.assertRaisesRegex(ValueError,'cold cell deadline'):
                self.replay()
        with patch.dict(w.policy,timeout=179),self.assertRaisesRegex(ValueError,'cold timing policy'):
            self.replay()
    def test_scope(self):
        # The checked-out file is staged next to trial.py only in a host bundle.
        root=patch.object(trial,'base',Path(__file__).resolve().parents[1])
        root.start()
        self.addCleanup(root.stop)
        old=trial.anchor_program()
        self.assertTrue(old.endswith('sleep(240)'))
        token=trial._cold_observers.set(SimpleNamespace(cold_start_ns=self.start))
        try:self.assertEqual(trial.anchor_program(),old.replace('sleep(240)',f'sleep({w.ANCHOR})'))
        finally:trial._cold_observers.reset(token)
        self.assertEqual(trial.anchor_program(),old)
    def test_real_reader_arguments(self):
        for cold in (True,False):
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp)
                stack=Mock(cold_start_ns=self.start)
                info={'scope':'synthetic-only'}
                with patch.object(teardown_trial.sp,'run'),patch.object(teardown_trial,'digest'), \
                     patch.object(os,'geteuid',return_value=0),patch.object(teardown_trial.sp,'Popen',side_effect=RuntimeError('stop before launch')) as create:
                    with self.assertRaisesRegex(RuntimeError,'stop before launch'):
                        teardown_trial.bind(info,root,stack,root,root.stat().st_ino,cell=True,cold=cold)
                    self.assertEqual(create.call_args.args[0][:4],['/usr/bin/timeout','-k','3',str(w.READER if cold else 230)])
    def test_host_expiry(self):
        sock=Mock()
        sock.__enter__=Mock()
        sock.__exit__=Mock(return_value=False)
        with patch.object(host_reader,'check'),patch.object(host_reader,'namespace',return_value='net:[1]'), \
             patch.object(time,'monotonic',side_effect=[0,w.READER]),self.assertRaisesRegex(ValueError,'host observation expired'):
            host_reader.serve(sock)
        sock.recv.assert_not_called()

    def test_release_boundary(self):
        import io
        for name in w.ORDER:
            latest=self.start+(w.SETUP_AND_CONTROL+w.ORDER.index(name)*180)*w.NS
            for delay in (0,1):
                row=dict(synthetic=True,production=False,stage=name)
                pipe=io.BytesIO()
                with patch.object(time,'monotonic_ns',return_value=latest+delay):
                    if delay:
                        with self.assertRaisesRegex(ValueError,'insufficient observation window'):
                            w.release_payload(self.start,row,pipe)
                        self.assertNotIn('released',row)
                        self.assertEqual(pipe.getvalue(),b'')
                    else:
                        self.assertEqual(w.release_payload(self.start,row,pipe),180)
                        self.assertEqual(row['released'],latest)
                        self.assertEqual(pipe.getvalue(),b'G')
                    with self.assertRaisesRegex(ValueError,'cold release scope'):
                        w.release_payload(self.start,row,pipe)
    def test_unconfirmed_release(self):
        for write in (0,1):
            row=dict(synthetic=True,production=False,stage=w.ORDER[0])
            stream=Mock()
            stream.write.return_value=write
            stream.flush.side_effect=BrokenPipeError('lost')
            with patch.object(time,'monotonic_ns',return_value=self.start+1),self.assertRaises((ValueError,BrokenPipeError)):
                w.release_payload(self.start,row,stream)
            self.assertNotIn('released',row)
            with self.assertRaisesRegex(ValueError,'cold release scope'):
                w.release_payload(self.start,row,stream)
            self.assertEqual(stream.write.call_count,1)


class ReaderLinks(unittest.TestCase):
    def test_tracing_fds(self):
        from stage_probe import loaded_programs
        from copy import deepcopy
        fds={}
        for i in range(4):
            info=f'prog_id:\t{100+i}\nprog_tag:\t{i+1:016x}\n'
            fds[str(i)]=dict(kind='anon_inode:bpf-prog',info=info)
            fds[str(i+4)]=dict(kind='anon_inode:bpf_link',info=info+
                f'link_type:\ttracing\nlink_id:\t{i+1}\nattach_type:\t24\ntarget_btf_id:\t{i+11}\n')
        a=dict(identity=dict(exe='a'*64,pid=1,birth=2,parent=3),descriptors=fds,begin=3,end=4)
        b=dict(deepcopy(a),begin=7,end=8)
        m=dict(before_workload=a,after_teardown=b,reader_sha256='a'*64,bound_ns=2,
               cell_released_ns=6,signal_ns=9)
        from accounting_inventory import OBSERVER_CALLBACKS
        ids=dict(zip(OBSERVER_CALLBACKS,range(11,15)))
        m['abi']={'btf':{'observer_targets':ids}}
        row=dict(released=5)
        wrong=deepcopy(m)
        for sample in ('before_workload','after_teardown'):
            link=wrong[sample]['descriptors']['4']
            link['info']=link['info'].replace('target_btf_id:\t11','target_btf_id:\t1001')
        with self.assertRaisesRegex(ValueError,'callback targets'):
            loaded_programs(wrong,row)
        self.assertEqual(len(loaded_programs(m,row)[1]),4)
        original=b['descriptors']['4']
        for fld,old,new in [('kind','bpf_link','other'),('info','0000000000000001','000000000000000f'),
                            ('info','link_id:\t1','link_id:\t9'),('info','prog_id:\t100','prog_id:\t110')]:
            with self.subTest(field=fld,value=new):
                b['descriptors']['4']=dict(original,**{fld:original[fld].replace(old,new)})
                with self.assertRaises(ValueError):loaded_programs(m,row)

    def test_fixture_btf_numbering(self):
        import struct
        from accounting_inventory import inspect,OBSERVER_CALLBACKS
        def build(names):
            strings=b'\0'
            types=struct.pack('<III',0,2<<24,0)
            for name in names:
                types+=struct.pack('<III',len(strings),12<<24,1)
                strings+=name.encode()+b'\0'
            return struct.pack('<HBBIIIII',0xeb9f,1,0,24,0,len(types),len(types),len(strings))+types+strings
        callbacks=OBSERVER_CALLBACKS
        targets=inspect(build(callbacks),with_targets=True)['observer_targets']
        self.assertEqual(targets,dict(zip(callbacks,range(2,6))))
        for names in (callbacks[:-1],callbacks+callbacks[:1]):
            with self.assertRaisesRegex(ValueError,'invalid type inventory'):
                inspect(build(names),with_targets=True)
