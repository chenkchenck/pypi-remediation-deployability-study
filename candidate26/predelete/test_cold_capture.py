import json,sys,unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock,patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
import cold_collect as c


class Capture(unittest.TestCase):
    def setUp(self):
        volume={'upstream':{'resolved':{}}}
        self.link=SimpleNamespace(root=Path('.'),schedule=SimpleNamespace(volume=volume,doc={}),windows=Mock())
        self.volume=volume
        stack=ExitStack()
        self.addCleanup(stack.close)
        for name,value in [('project',{'name':'合成'}),('preserve',None),
                           ('cold_cache.inventory',{}),('cold_cache.layout',[]),
                           ('cold_cache.after_stop',{}),('observations',[])]:
            stack.enter_context(patch('cold_collect.'+name,return_value=value))
        stack.enter_context(patch('cold_destinations.check_peers'))
        self.assess=stack.enter_context(patch('cold_collect.assess',side_effect=lambda x:x.update(review=True)))

    def save(self,name,obj):
        self.assertEqual(name,'cold-before-removal.json')
        self.raw=json.dumps(obj).encode()

    def test_bound_before_enrichment(self):
        result,_=c.collect(self.link,self.save)
        self.assertTrue(result['review'])
        self.assertNotIn('review',json.loads(self.raw))
        self.assertEqual(self.volume['cold_capture_sha256'],c.digest(self.raw))
        with self.assertRaisesRegex(ValueError,'capture reuse'):
            c.collect(self.link,self.save)

    def test_failed_assessment_keeps_only_raw(self):
        self.assess.side_effect=ValueError('bad report')
        with self.assertRaisesRegex(ValueError,'bad report'):
            c.collect(self.link,self.save)
        self.assertTrue(self.raw)
        self.assertNotIn('cold_capture_sha256',self.volume)
