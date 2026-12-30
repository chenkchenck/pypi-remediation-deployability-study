import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch

import offline_probe as probe
from onefile import pinned
from rehearsal import IMAGES


class ByteProbe(unittest.TestCase):
    def setUp(self):
        self.root=Path('/quota')
        self.cell=dict(key=['synthetic-id','3.11','linux/amd64'],offline_handoff={'files':{'wheel':'pin'}},
                       commit='c',run_id='1',attempt='1',fingerprint='fp',loop='7:1',image=IMAGES['3.11'],
                       proxy_removed=True,synthetic=True,production_eligible=False,
                       records=[dict(execution_id=i,mounts=[dict(Destination='/tmp',Source='/quota/tmp')])
                                for i in ('resolution','download')])

    def execute(self,root,r,args,network,lifetime_image):
        self.assertEqual(network,'none')
        self.assertEqual(lifetime_image,IMAGES['3.11'])
        self.assertEqual(args,probe.launch(self.root,lifetime_image))
        self.assertFalse(any('proxy' in arg for arg in args))
        mounts=[]
        lines=[]
        writable={}
        for dest,name in [('/tmp','tmp'),('/mnt/site','site'),('/mnt/stage2_report','report'),
                          (probe.DEST,'offline')]:
            rw=writable[dest]=dest!=probe.DEST
            mounts.append(dict(Destination=dest,Source=str(root/name),RW=rw,Type='bind',Propagation='rprivate'))
            lines.append(f"1 0 7:1 /{name} {dest} {'rw' if rw else 'ro'},nosuid,nodev - ext4 /dev/loop1 rw")
        r.update(mounts=mounts,namespace_before_release=dict(lines=lines,writable=writable),
                 runtime_contract=dict(NetworkMode='none'),image_id='image',
                 created_environment=dict(role='offline',image_id='image'),quota_device='7:1',
                 stdout=json.dumps(dict(synthetic=True,production_eligible=False,uid=65534,
                      readonly=True,sha256=pinned(False)[2],python='3.11.18',write_errno=[13,30])))
        from subprocess import CompletedProcess
        return CompletedProcess(args,0)

    def test_probe_and_rejections(self):
        with patch('cell26.execute',side_effect=self.execute),patch('cold_cache.verify_offline') as check:
            with patch('stage_review.check_cold_transition') as transition:
                probe.run(self.cell,self.root)
                transition.assert_called_once_with(self.cell['records'][-1])
            self.assertEqual(check.call_count,2)
        probe.review(self.cell)
        for k,v in [('execution_id','download'),('handoff_sha256','other'),('quota_device','7:2'),
                    ('runtime_contract',{'NetworkMode':'bridge'}),('launch',[]),('probe_result',{})]:
            bad=copy.deepcopy(self.cell)
            bad['records'][-1][k]=v
            with self.subTest(k=k),self.assertRaises(ValueError):
                probe.review(bad)

    def test_prelaunch(self):
        with patch('cell26.execute') as execute:
            for k,v in [('proxy_removed',False),('synthetic',False),('production_eligible',True)]:
                with self.assertRaisesRegex(ValueError,'probe scope'):
                    probe.run(self.cell|{k:v},self.root)
            with patch('cold_cache.verify_offline',side_effect=ValueError('digest')):
                with self.assertRaisesRegex(ValueError,'digest'):
                    probe.run(self.cell,self.root)
            execute.assert_not_called()
