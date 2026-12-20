import unittest
from unittest.mock import patch
from pathlib import Path
import json

class Env(unittest.TestCase):
    def setUp(self):
        self.ip='172.18.0.2'
        self.url='http://'+self.ip+':18080'
        self.online={'HTTP_PROXY':self.url,'HTTPS_PROXY':self.url,
            'NO_PROXY':self.ip+',127.0.0.1,localhost','PIP_INDEX_URL':self.url+'/simple/',
            'PIP_TRUSTED_HOST':self.ip}
        self.opts=['--env='+k+'='+v for k,v in self.online.items()]
        self.image=json.loads((Path(__file__).resolve().parents[1]/'audit25/images.json').read_text())['3.11']
        self.cid='a'*64
        self.base=['LANG=C.UTF-8','PATH=/bin','PYTHON_VERSION=3.11.7']
        self.ref=dict(Id='sha256:'+'b'*64,Os='linux',Architecture='amd64',Config=dict(Env=self.base))
        self.row=dict(image=self.image,python_version='3.11',stage='dependency_resolution',proxy_ip=self.ip)
        self.extra=['HOME=/tmp','TMPDIR=/tmp','PIP_DISABLE_PIP_VERSION_CHECK=1']
        self.info=dict(Id=self.cid,Image=self.ref['Id'],State=dict(Status='created',Running=False),
                       Config=dict(Image=self.image,Env=self.base+self.extra+[x[6:] for x in self.opts]))
    def test_proxy(self):
        from launch_env import proxy_options
        self.assertEqual(proxy_options(self.opts,self.ip),self.opts)
        for bad in (self.opts[:-1],self.opts[:-1]+self.opts[:1],self.opts+['--env=HTTP_PROXY='],
                    self.opts[1:]+['--env=HTTP_PROXY=http://bad.invalid'],self.opts+['--env=http_proxy=x']):
            with self.assertRaisesRegex(ValueError,'proxy environment'):
                proxy_options(bad,self.ip)
    def test_created(self):
        from launch_env import validate
        receipt=validate(self.info,self.ref,self.row,self.cid)
        self.assertEqual(receipt['container'],self.cid)
        for addition in ['TEST_TOKEN=PRIVATE','PIP_INDEX_URL=PRIVATE','HTTPS_PROXY','HTTP_PROXY=PRIVATE','']:
            with self.assertRaises(ValueError) as error:
                validate(dict(self.info,Config=dict(self.info['Config'],Env=self.info['Config']['Env']+[addition])),
                         self.ref,self.row,self.cid)
            self.assertNotIn('PRIVATE',str(error.exception))
        for info in [dict(self.info,Image='changed'),dict(self.info,Id='other'),
                     dict(self.info,State=dict(Status='running',Running=True))]:
            with self.assertRaisesRegex(ValueError,'created identity'):
                validate(info,self.ref,self.row,self.cid)
    def test_modes(self):
        from launch_env import validate
        for role,extra in [('proxy',['SSL_CERT_FILE=/origin/cert']),
                           ('offline',self.extra+['PIP_NO_INDEX=1','PIP_FIND_LINKS=/mnt/offline_cache'])]:
            row=dict(self.row,stage='import_smoke_test')
            info=dict(self.info,Config=dict(Image=self.image,Env=self.base+extra))
            self.assertEqual(validate(info,self.ref,row,self.cid,proxy=role=='proxy')['role'],role)
            with self.assertRaisesRegex(ValueError,'container environment'):
                validate(self.info,self.ref,row,self.cid,proxy=role=='proxy')

    def test_bad_env_never_starts(self):
        import cell26
        r=dict(self.row,stage='metadata_verification',synthetic=True,
               admission_probe=True,verify_joined_env=True)
        created=dict(self.info,HostConfig=dict(CgroupParent='unit.slice'))
        created['Config']['Env'].append('UNEXPECTED_TOKEN=PRIVATE')
        with patch('cell26.cmd',side_effect=[self.cid,json.dumps([created])]), \
                patch('launch_env.cmd',return_value=json.dumps([self.ref])), \
                patch('cell26.remove') as remove,patch('admission26.start') as start:
            with self.assertRaisesRegex(ValueError,'container environment'):
                cell26._execute(Path('/fixture'),r,[self.image,'python','-V'],'none','unit.slice')
        start.assert_not_called()
        remove.assert_called_once_with(self.cid,r)
        self.assertNotIn('PRIVATE',json.dumps(r))
