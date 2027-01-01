import os,sys,time,json,tempfile,unittest,select
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
from proxy_lifetime import stable,validate
from isolated_transfer import canonical,digest,wait_shutdown


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.record=dict(at=1,confirmed=2,last_live=5,exit_seen=6,checked=7,absent=8,birth=1,pid=42,ppid=41,
            boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started='x',poll_events=select.POLLIN,
            state=dict(StartedAt='x',Status='exited',Pid=0,Running=False,Dead=False,Error='',OOMKilled=False,
                       ExitCode=0,FinishedAt='y'))

    def test_missing_or_late(self):
        validate(self.record,3,4)
        validate(dict(self.record,poll_events=select.POLLIN|select.POLLHUP),3,4)
        for mask in (True,select.POLLIN|select.POLLERR,select.POLLIN|select.POLLNVAL):
            with self.subTest(mask=mask),self.assertRaisesRegex(ValueError,'lifecycle'):
                validate(dict(self.record,poll_events=mask),3,4)
        for name,value in [('confirmed',3),('last_live',4),('exit_seen',5),('absent',7),('poll_events',0),('boot','other')]:
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'lifecycle'):
                validate(dict(self.record,**{name:value}),3,4)

    def test_status(self):
        for name,value in [('StartedAt','changed'),('Running',True),('OOMKilled',True),('ExitCode',137),('Pid',1),('ExitCode',False),('Pid',False),('Error',None),('Dead',True)]:
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'runtime'):
                validate(dict(self.record,state=dict(self.record['state'],**{name:value})),3,4)

    def test_substitute(self):
        peer=dict(daemon='d',id='i',pid=10,image='a',started='t',at=1)
        stable(peer,dict(peer,at=2))
        for k in ('daemon','pid','started','id','image'):
            with self.assertRaisesRegex(ValueError,'changed'):stable(peer,dict(peer,at=2,**{k:'other'}))

    def test_shutdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            pin=digest(b'test')
            (root/'control.json').write_bytes(b'test')
            (root/'shutdown').write_bytes(canonical(dict(manifest=pin,action='stop')))
            wait_shutdown(root,pin)
            with self.assertRaisesRegex(ValueError,'shutdown binding'):wait_shutdown(root,'other')
            (root/'context').touch()
            with self.assertRaisesRegex(ValueError,'shutdown binding'):wait_shutdown(root,pin)

class HostRelease(unittest.TestCase):
    """Real pidfds and shutdown files, simulated Docker state and schedule clock."""
    def test_release(self):
        from types import SimpleNamespace
        from contextlib import ExitStack
        from subprocess import Popen
        from proxy_lifetime import monitor,release,removed
        from transfer_host import Windows
        from cold_sidecar import manifest
        from unittest.mock import Mock
        def engine(child,cid):
            def cmd(op,*args):
                if op=='info':return cid[:32]
                if op=='ps':return ''
                self.assertEqual((op,args),('inspect',(cid,)))
                live=child.poll() is None
                state=dict(Running=live,Paused=False,Restarting=False,Pid=child.pid if live else 0,
                           StartedAt='start',FinishedAt='' if live else 'end',Status='running' if live else 'exited',
                           Dead=False,Error='',ExitCode=child.returncode,OOMKilled=False)
                return json.dumps([dict(Id=cid,Image='fixture',RestartCount=0,State=state)])
            return cmd
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as cleanup:
            root=Path(tmp)
            for name in ('requests','responses','control'):
                (root/'handoff'/name).mkdir(parents=True)
            cell='c'*32
            doc=manifest(cell,[dict(target_id='synthetic-'+cell,execution_id=str(i+1)*32,
                run_id='123',python_version='3.12',stage=stage) for i,stage in enumerate(
                ('dependency_resolution','dependency_acquisition'))])
            host=Windows(root,doc)
            host.index=2
            schedule=SimpleNamespace(doc=doc,cursor=6,volume={},head={'image':'fixture'},verify=Mock())
            children,commands,peers=[],[],[]
            with ExitStack() as stack:
                for k in ('a','b'):
                    child=Popen([sys.executable,'-IB','-c',
                        'import sys,time,pathlib; p=pathlib.Path(sys.argv[1]); end=time.monotonic()+5\n'
                        'while not p.exists() and time.monotonic()<end: time.sleep(.01)\n'
                        'sys.exit(0 if p.exists() else 1)',str(host.control/'shutdown')])
                    cleanup.callback(child.wait)
                    cleanup.callback(child.kill)
                    children.append(child)
                    cid=k*64
                    commands.append(engine(child,cid))
                    peers.append(stack.enter_context(monitor(commands[-1],cid,'fixture')))
                first=time.monotonic_ns()
                last=time.monotonic_ns()
                schedule.retired=[None]*4+[(None,None,None,None,first),(None,None,{'at':last})]
                with self.assertRaisesRegex(ValueError,'shutdown order'):
                    release(host,schedule,commands,[peers[0]]*2)
                self.assertFalse((host.control/'shutdown').exists())
                release(host,schedule,commands,peers)
                with self.assertRaisesRegex(ValueError,'shutdown replay'):
                    release(host,schedule,commands,peers)
                wait_shutdown(host.control,digest(host.raw))
                for child in children:self.assertEqual(child.wait(timeout=3),0)
            for cmd,p in zip(commands,peers):
                removed(cmd,p)
                validate(p,first,last)
