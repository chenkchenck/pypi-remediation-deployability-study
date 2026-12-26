from email.message import Message
from pathlib import Path
from unittest.mock import patch,Mock
from urllib.request import Request
import socket,tempfile,unittest,json
import onefile as f


class OneFile(unittest.TestCase):
    def test_invalid_routes(self):
        for addr in ('127.0.0.1','192.168.0.1','169.254.169.254','224.0.0.1','0.0.0.0','100.64.1.1','198.51.100.9'):
            rows=[(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',(x,443)) for x in ('8.8.8.8',addr)]
            with self.subTest(addr=addr),patch('onefile.socket.getaddrinfo',return_value=rows),self.assertRaisesRegex(ValueError,'non-public'):
                f.public_v4()

    def test_request(self):
        with tempfile.TemporaryDirectory() as d,patch('onefile.fetch') as fetch:
            item=f.OnlyFile(d)
            for url,method in [(f.URL+'?other','GET'),(f.URL,'POST'),(f.URL.replace('https','http'),'GET'),
                               (f.URL.replace(f.HOST,'example.invalid'),'GET'),(f.URL.replace(f.HOST,f.HOST+':444'),'GET')]:
                with self.subTest(url=url),self.assertRaisesRegex(ValueError,'unapproved'):
                    item.open(Request(url,method=method),30)
            fetch.assert_not_called()
            fetch.side_effect=TimeoutError()
            with self.assertRaises(TimeoutError):
                item.open(Request(f.URL),30)
            self.assertFalse(json.loads((Path(d)/'request.json').read_bytes())['complete'])
            with self.assertRaisesRegex(ValueError,'already attempted'):
                item.open(Request(f.URL),30)
            fetch.assert_called_once()

    def test_invalid_response(self):
        for code,key,value,why in [(302,None,None,'redirect'),(200,'Location','other','redirect'),
                                    (200,'Content-Length','5','framing'),(200,'Transfer-Encoding','chunked','framing'),
                                    (200,'Content-Encoding','gzip','framing'),(200,None,None,'identity')]:
            response=Mock(status=code,headers=Message())
            response.headers['Content-Length']=str(f.SIZE)
            if key:response.headers[key]=value
            response.read.return_value=b'x'*f.SIZE
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,why):
                f.checked_body(response)
            if why!='identity':response.read.assert_not_called()

    def test_drift(self):
        with self.assertRaisesRegex(ValueError,'unexpected'):
            f.candidate_overlay('')

    def test_overlay_and_transport(self):
        import zipfile,hashlib
        path=Path(__file__).resolve().parents[1]/'stage2-framework-v0.2.24-internal-route-attestation.zip'
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),'0a8b5a9b048695e82605baf79b8d8adc47a9a54b5586cf25daa7e011091b2df6')
        with zipfile.ZipFile(path) as archive:
            source=archive.read('src/stage2_framework/layer_b_proxy.py').decode()
        overlay=f.candidate_overlay(source)
        self.assertNotIn('urllib.request.build_opener(',overlay)
        compile(overlay,'reviewed-proxy','exec')
        import public_probe
        for script in (public_probe.SERVER,public_probe.CLIENT):
            compile(script,'fixture','exec')
        self.assertNotIn('pip install',public_probe.CLIENT)

class Metadata(unittest.TestCase):
    def test_mutually_exclusive(self):
        url,size,sha=f.pinned(True)
        self.assertEqual(url,f.URL+'.metadata')
        self.assertEqual(size,3204)
        with tempfile.TemporaryDirectory() as d,patch('onefile.fetch') as fetch:
            for enabled,other in [(False,url),(True,f.URL)]:
                item=f.OnlyFile(d,metadata=enabled)
                with self.assertRaisesRegex(ValueError,'unapproved request'):
                    item.open(Request(other),20)
            fetch.assert_not_called()
            fetch.return_value=b'x'*size
            with self.assertRaisesRegex(ValueError,'transport digest'):
                item.open(Request(url),20)
            with self.assertRaisesRegex(ValueError,'already attempted'):
                item.open(Request(url),20)
            fetch.assert_called_once()
        with self.assertRaisesRegex(ValueError,'asset selector'):f.pinned(1)
