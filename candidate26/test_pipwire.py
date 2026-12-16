import json
import unittest
from pipwire import CLIENT,command,verify,URL,SHA256

class Client(unittest.TestCase):
    ip='172.18.0.2'
    def setUp(self):
        self.records=[dict(status=403)]
        for i in range(3):
            good=i<2
            sha=SHA256 if good else '1'+SHA256[1:]
            endpoint='http://'+self.ip+':18080/'+URL[8:]+'#sha256='+sha
            args=('-I -B -m pip --isolated --disable-pip-version-check --no-input download --no-cache-dir '
                  '--no-index --no-deps --require-hashes --only-binary=:all: --progress-bar off --retries 0 '
                  '--timeout 40 --trusted-host').split()+[self.ip,'--dest','/tmp/check-'+str(i),endpoint]
            self.records.append(dict(index=i,args=args,code=int(not good),
                    files={URL.split('/')[-1]:SHA256} if good else {},
                    stderr='' if good else 'DO NOT MATCH THE HASHES '+sha+' '+SHA256))
    def verify(self):
        return verify('\n'.join(map(json.dumps,self.records)),self.ip)
    def test_positive(self):
        compile(CLIENT,'<synthetic>','exec')
        self.assertEqual(command(self.ip)[5],CLIENT)
        self.assertEqual(len(self.verify()),64)
    def test_destinations(self):
        for ip in ('8.8.8.8','127.0.0.1','169.254.169.254','0.0.0.0'):
            with self.assertRaises(ValueError):command(ip)
    def test_other_error(self):
        self.records[-1]['stderr']='timeout'
        with self.assertRaisesRegex(ValueError,'hash rejection'):self.verify()
    def test_mismatch_written(self):
        self.records[-1]['files']={'unexpected':'file'}
        with self.assertRaisesRegex(ValueError,'hash rejection'):self.verify()
    def test_pip_mode(self):
        self.records[1]['args'][7]='install'
        with self.assertRaisesRegex(ValueError,'command drift'):self.verify()
    def test_corrupt_hit(self):
        self.records[2]['files']={}
        with self.assertRaisesRegex(ValueError,'positive control'):self.verify()
