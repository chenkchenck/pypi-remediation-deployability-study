import json,unittest
from unittest.mock import patch
from mailbox_bridge import observe,proxy_guard,OPTION,EMPTY_PROXY

class BridgeTests(unittest.TestCase):
    @patch('builtins.print')
    def test_proxy(self,out):
        clean=[item[6:] for item in EMPTY_PROXY]
        proxy_guard(dict(Id='a',Config=dict(Env=clean)))
        for key in ['http_proxy','HTTPS_PROXY','All_Proxy','no_proxy','FTP_PROXY']:
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'injected proxy'):
                proxy_guard(dict(Id='b',Config=dict(Env=clean+[key+'=unexpected'])))
        self.assertEqual(out.call_count,1)

    @patch('builtins.print')
    @patch('mailbox_bridge.docker')
    def test_members(self,docker,out):
        d=dict(Name='a',Internal=True,EnableIPv6=False,Driver='bridge',Options={OPTION:'isolated'},
               IPAM=dict(Config=[dict(Subnet='172.30.0.0/24',Gateway='172.30.0.1')]),
               Containers={'p':dict(IPv4Address='172.30.0.2/24')})
        docker.return_value=json.dumps([d])
        observe('a',{'p':2})
        for change in [dict(Name='b'),dict(Internal=False),dict(EnableIPv6=True),
                       dict(Options={OPTION:'nat'}),dict(Containers={}),
                       dict(Containers=dict(d['Containers'],other=dict(IPv4Address='172.30.0.3/24')))]:
            docker.return_value=json.dumps([dict(d,**change)])
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,'bridge scope'):
                observe('a',{'p':2})
