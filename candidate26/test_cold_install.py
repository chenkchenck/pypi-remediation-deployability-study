import base64,copy,io,json,tempfile,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
import cold_install as ci
import cold_target,cold_site
from rehearsal import IMAGES,stages


class Tail(unittest.TestCase):
    def test_frozen(self):
        for version,image in IMAGES.items():
            plan=ci.cold_prefix.commands(version,tail=True)
            self.assertEqual(list(plan),stages[6:])
            self.assertTrue(all(c[:3]==[image,'python','-c'] for c in plan.values()))
            install=plan[stages[6]][-1]
            self.assertIn(cold_target.identity()['artifact_sha256'],install)
            self.assertIn('--no-index',install)
            self.assertIn('--find-links=/mnt/offline_cache',install)
            self.assertIn("canonical = 'consumer'",plan[stages[7]][-1])
        with zipfile.ZipFile(io.BytesIO(cold_target.build())) as z:
            self.assertEqual(z.read('consumer.py'),b'VALUE = 1\n')
            self.assertEqual([n for n in z.namelist() if n.endswith('.py')],['consumer.py'])

    def test_wrong_scope(self):
        for n in (7,9,10):
            with self.assertRaisesRegex(ValueError,'nine stage binding'):
                ci.review(dict(records=[dict(execution_id='same')]*n))

    def test_tree(self):
        cell={'key':['test','3.11','linux/amd64']}
        expected={'consumer.py':b'VALUE = 1\n','packaging/__init__.py':b'pass'}
        meta='consumer-1.dist-info/'
        files=expected|{meta+'REQUESTED':b'',meta+'direct_url.json':json.dumps(dict(
            url='file:///mnt/cache/'+cold_target.NAME,archive_info=dict(
                hashes=dict(sha256=cold_target.identity()['artifact_sha256'])))).encode()}
        for folder in (meta,'packaging-24.2.dist-info/'):
            files[folder+'INSTALLER']=b'pip\n'
            files[folder+'RECORD']=b'consumer.py,,\n' if folder==meta else b'packaging/__init__.py,,\n'
        with tempfile.TemporaryDirectory() as d,patch.object(ci,'payloads',return_value=expected):
            for name,body in files.items():
                p=Path(d)/name
                p.parent.mkdir(exist_ok=True)
                p.write_bytes(body)
            tree=cold_site.scan(Path(d))
            ci.check_tree(cell,tree)
            for name,body,error in [('consumer.py',b'x','installed bytes'),('x.pth',b'x','unexpected installed'),
                                    (meta+'RECORD',b'consumer.py,,\npackaging/__init__.py,,\n','import scope')]:
                bad=copy.deepcopy(tree)
                bad['files'][name]=base64.b64encode(body).decode()
                with self.assertRaisesRegex(ValueError,error):ci.check_tree(cell,bad)
            (Path(d)/'escape').symlink_to('consumer.py')
            with self.assertRaisesRegex(ValueError,'site file'):cold_site.scan(Path(d))
