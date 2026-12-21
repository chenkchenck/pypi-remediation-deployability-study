import sys,unittest,tempfile,subprocess
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
import closed,offline_plan,diskprobe
from ancestry import expected_cases

class Closed(unittest.TestCase):
    def test_boundary(self):
        facts=dict(net='new',host='original',daemon='new',links=['lo'],routes=[],routes6=[])
        closed.isolated(facts)
        for key,value in dict(net='original',daemon='original',links=['lo','eth0'],routes=[1],routes6=[1]).items():
            with self.subTest(key=key),self.assertRaises(ValueError):closed.isolated(dict(facts,**{key:value}))

    def test_scope(self):
        self.assertEqual(expected_cases('--closed-pair'),closed.ONLINE)
        self.assertNotIn('offline_cache',str(diskprobe.bindings(Path('/scratch'),False,'fixture')))
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)/'closed'
            subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('make_closed.py')),str(dest),'3.11'],check=True)
            raw=dest.read_bytes()
            closed.load(raw,offline_plan.IMAGES['3.11'])
            with self.assertRaisesRegex(ValueError,'proxy plan'):closed.load(raw,offline_plan.IMAGES['3.13'])
            with self.assertRaisesRegex(ValueError,'digest'):closed.load(raw+b' ','bad')

    def test_origin_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'private'
            source.write_bytes(b'fixture')
            source.chmod(0o500)
            dest=Path(tmp)/'public'
            closed.public_script(source,dest)
            self.assertEqual(source.stat().st_mode & 0o777,0o500)
            self.assertEqual(dest.stat().st_mode & 0o777,0o444)
            self.assertEqual(dest.read_bytes(),source.read_bytes())
            with self.assertRaises(FileExistsError):closed.public_script(source,dest)
