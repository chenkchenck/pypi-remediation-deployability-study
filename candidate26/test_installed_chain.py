import unittest
import io,json,os,tempfile,zipfile
from pathlib import Path
from rehearsal import prepare
import dependency_chain as chain
from site_probe import read_tree
from installed_chain import audit


class Site(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        leaf=prepare(root)
        self.site=root/'site'
        self.site.mkdir()
        self.wheels={leaf.name:leaf.read_bytes(),chain.BRIDGE:chain.wheel('bridge'),
                     'consumer-1-py3-none-any.whl':chain.wheel('consumer')}
        for name,data in self.wheels.items():
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for file in z.namelist():
                    path=self.site/file
                    path.parent.mkdir(exist_ok=True)
                    path.write_bytes(z.read(file))
            meta=self.site/(name.split('-')[0]+'-1.dist-info')
            (meta/'INSTALLER').write_bytes(b'pip\n')
            if name.startswith('consumer'):
                (meta/'REQUESTED').touch()
                (meta/'direct_url.json').write_text(json.dumps(dict(url='file:///mnt/cache/'+name,
                    archive_info=dict(hashes=dict(sha256=chain.TARGET)))))
    def verify(self):
        return audit(read_tree(self.site,os.getuid()),self.wheels,'3.12')
    def test_control(self):
        self.assertEqual(len(self.verify()),17)
    def test_missing(self):
        (self.site/'fixture.py').unlink()
        with self.assertRaisesRegex(ValueError,'installed payload'):self.verify()
    def test_extra(self):
        (self.site/'injected.pth').touch()
        with self.assertRaisesRegex(ValueError,'installed inventory'):self.verify()
    def test_altered(self):
        (self.site/'bridge-1.dist-info/METADATA').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'installed payload'):self.verify()
    def test_symlink(self):
        (self.site/'alias').symlink_to('fixture.py')
        with self.assertRaisesRegex(ValueError,'unexpected type'):self.verify()
    def test_hardlink(self):
        os.link(self.site/'fixture.py',self.site/'alias')
        with self.assertRaisesRegex(ValueError,'unsafe file'):self.verify()
    def test_special(self):
        os.mkfifo(self.site/'fifo')
        with self.assertRaisesRegex(ValueError,'unexpected type'):self.verify()
    def test_misbound_source(self):
        d=self.site/'consumer-1.dist-info/direct_url.json'
        d.write_text(d.read_text().replace('consumer','fixture'))
        with self.assertRaisesRegex(ValueError,'direct source'):self.verify()
    def test_cache_change(self):
        self.wheels[chain.LEAF]+=b'x'
        with self.assertRaisesRegex(ValueError,'wheel bytes'):self.verify()
