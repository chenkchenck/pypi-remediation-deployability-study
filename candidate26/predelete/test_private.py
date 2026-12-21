from copy import deepcopy
from pathlib import Path
import unittest,tomllib
import private as p

class Manager(unittest.TestCase):
    def test_endpoints(self):
        base=Path('/var/tmp/stage2ABCDEFGH')
        for version in (3,4):
            d={'version':version,'plugins':{p.OPT:{'path':''},p.VER:{'bin_dir':''}}}
            if version==4:
                d['plugins'].update({p.SERVER+k:{'address':''} for k in ('grpc','grpc-tcp','ttrpc','metrics','debug')})
            doc=tomllib.loads(p.config(base,d))
            if version==4:
                doc['plugins']={**d['plugins'],**doc['plugins']}
                doc['debug']={'level':''}
            else:
                doc.update(metrics={'address':''},debug={'address':''})
            p.check(base,d,doc)
            for field,value in [('imports',['/etc/other']),('proxy_plugins',{'x':1}),
                                ('state','/run/containerd'),('disabled_plugins',[]),('debug',{'address':'0.0.0.0:1'})]:
                with self.assertRaises(ValueError):p.check(base,d,dict(doc,**{field:value}))
            for name in ('grpc','ttrpc'):
                bad=deepcopy(doc)
                (bad['plugins'][p.SERVER+name] if version==4 else bad[name])['address']='/run/containerd/containerd.sock'
                with self.assertRaises(ValueError):p.check(base,d,bad)
