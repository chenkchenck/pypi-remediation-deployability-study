import tempfile,unittest
from pathlib import Path
from transfer_mounts import check,binds


class Handoff(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name).resolve()
        for name in ['handoff','handoff/requests','handoff/responses','handoff/control','tmp']:
            (self.root/name).mkdir()
        self.a=self.mount('handoff/requests','/transfer/out',True)
        self.b=self.mount('handoff/responses','/transfer/in',False)
        self.c=self.mount('handoff/control','/transfer/control',False)
        self.tmp=self.mount('tmp','/tmp',True)

    def mount(self,name,dest,rw):
        return dict(Source=str(self.root/name),Destination=dest,RW=rw,Type='bind',Propagation='rprivate')

    def test_reciprocal(self):
        for role,ms in [('private',[self.a,self.b,self.c]),('target',[self.tmp]),
                        ('upstream',[self.c,dict(self.a,Source=self.b['Source']),dict(self.b,Source=self.a['Source'])])]:
            self.assertEqual(check(self.root,role,dict(Mounts=ms)),binds(self.root,role))

    def test_exposure(self):
        for name in ['handoff/requests','handoff','handoff/responses','handoff/control','.']:
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'exposed'):
                check(self.root,'target',dict(Mounts=[self.mount(name,'/mnt/cache',False)]))

    def test_alias(self):
        (self.root/'alias').symlink_to(self.root/'handoff')
        with self.assertRaisesRegex(ValueError,'source'):
            check(self.root,'target',dict(Mounts=[self.mount('alias','/tmp',True)]))

    def test_reversal_and_shadow(self):
        for bad in [[self.a,self.b],[self.a,self.b,dict(self.c,RW=True)],[],[self.a],[self.a,self.a,self.b],[self.a,dict(self.b,RW=True)],
                    [self.a,self.b,self.mount('tmp','/transfer/in/x',True)],
                    [self.a,self.b,self.mount('handoff','/cache',True)],
                    [self.a,dict(self.b,Propagation='shared')]]:
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                check(self.root,'private',dict(Mounts=bad))
        with self.assertRaisesRegex(ValueError,'direction'):
            check(self.root,'upstream',dict(Mounts=[self.a,self.b]))

    def test_private_target_admission(self):
        from transfer_mounts import target_admission
        from unittest.mock import patch
        info=dict(Mounts=[self.tmp])
        target_admission(self.root,info)
        with patch.object(Path,'read_text',return_value='7 6 0:1 / '+str(self.root/'tmp'/'alias')+' rw'):
            with self.assertRaisesRegex(ValueError,'nested mount'):
                target_admission(self.root,info)
