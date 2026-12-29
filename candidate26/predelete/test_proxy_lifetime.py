import os,sys,time,json,tempfile,unittest,select
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
from proxy_lifetime import stable,validate
from isolated_transfer import canonical,digest,wait_shutdown


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.record=dict(at=1,confirmed=2,last_live=5,exit_seen=6,checked=7,absent=8,birth=1,pid=42,ppid=41,
            boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started='x',poll_events=select.POLLIN,
            state=dict(StartedAt='x',Status='exited',Pid=0,Running=False,Error='',OOMKilled=False,
                       ExitCode=0,FinishedAt='y'))

    def test_missing_or_late(self):
        validate(self.record,3,4)
        for name,value in [('confirmed',3),('last_live',4),('exit_seen',5),('absent',7),('poll_events',0),('boot','other')]:
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'lifecycle'):
                validate(dict(self.record,**{name:value}),3,4)

    def test_status(self):
        for name,value in [('StartedAt','changed'),('Running',True),('OOMKilled',True),('ExitCode',137),('Pid',1)]:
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
