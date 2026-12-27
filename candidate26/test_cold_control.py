import socket,unittest
from unittest.mock import patch
from cold_control import INDEX,MEDIA,restricted_transport


class Cold(unittest.TestCase):
    def test_route(self):
        get=restricted_transport(self.fail)
        with patch('socket.getaddrinfo') as dns:
            for addr in [INDEX+'x',INDEX+'?x',INDEX.replace('pypi.org','localhost')]:
                with self.assertRaisesRegex(ValueError,'control route'),get(addr,MEDIA):
                    self.fail()
            dns.assert_not_called()

    def test_dns(self):
        get=restricted_transport(self.fail)
        for ip in ['127.0.0.1','10.0.0.1','169.254.169.254','224.0.0.1','100.64.0.1']:
            rows=[(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',(s,443))
                  for s in ('8.8.8.8',ip)]
            with patch('socket.getaddrinfo',return_value=rows),patch('socket.socket') as sock:
                with self.assertRaisesRegex(ValueError,'non-public route'),get(INDEX,MEDIA):
                    self.fail()
                sock.assert_not_called()

    def test_transport_timeout(self):
        get=restricted_transport(self.fail)
        with patch('socket.getaddrinfo') as dns:
            for t in (True,0,31,float('nan')):
                with self.assertRaisesRegex(ValueError,'socket timeout'),get(INDEX,MEDIA,timeout=t):
                    self.fail()
            dns.assert_not_called()

    def test_overlay(self):
        from cold_control import handler_overlay
        from rehearsal import prepare
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as td:
            root=Path(td)
            prepare(root)
            original=(root/'candidate-src/stage2_framework/layer_b_proxy.py').read_text()
            text=handler_overlay(original)
            self.assertNotIn('urllib.request.build_opener(',text)
            for hook in ('controls.lookup(', 'controls.receive(', 'controls.publish('):
                self.assertEqual(text.count(hook),1)
            with self.assertRaisesRegex(ValueError,'unexpected proxy input'):
                handler_overlay(original+' ')

    def test_sidecar_scope(self):
        from cold_sidecar import manifest,create
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from request_window import canonical
        cell='a'*32
        ids=[dict(stage=stage,run_id='123',python_version='3.12',execution_id=k*32,target_id='synthetic-'+cell)
             for stage,k in zip(('dependency_resolution','dependency_acquisition'),'bc')]
        for change in [dict(run_id='124'),dict(execution_id='b'*32),dict(target_id='real'),dict(python_version='3.13')]:
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,'control identities'):
                manifest(cell,[ids[0],dict(ids[1],**change)])
        with TemporaryDirectory() as d:
            root=Path(d)
            path=root/'control.json'
            doc=manifest(cell,ids)
            path.write_bytes(canonical(dict(doc,production_eligible=True)))
            with self.assertRaisesRegex(ValueError,'control manifest'):
                create(root,root)
            path.write_bytes(canonical(doc))
            create(root,root)
            with self.assertRaises(FileExistsError):
                create(root,root)
