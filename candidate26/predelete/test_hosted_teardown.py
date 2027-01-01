"""No engine access. Assert the order of cleanup and restrictive table removal."""
import tempfile,unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
import hosted_dual as dual

class Teardown(unittest.TestCase):
    def setUp(self):
        stack=ExitStack()
        self.addCleanup(stack.close)
        self.out=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.snap={'table':{'nftables':[{'table':{'name':dual.TABLE,'family':'inet','handle':123}}]}}
        for name in ('cleanup','docker','bridge','observe','nft'):
            setattr(self,name,stack.enter_context(patch.object(dual,name)))
        self.bridge.return_value={'Id':'exclusive'}
        self.observe.return_value=self.snap
        self.docker.return_value=''
        self.nft.return_value='{"nftables":[]}'
        self.cleanup.side_effect=lambda *a:(self.out/'cleanup').write_bytes(b'cleaned\n')

    def finish(self):
        dual.teardown('root','disk',self.out,'image','exclusive',self.snap)

    def test_aborts(self):
        for exc in (InterruptedError,TimeoutError,KeyboardInterrupt,OSError):
            with self.subTest(exc=exc):
                self.cleanup.side_effect=exc
                with self.assertRaises(exc):self.finish()
                self.nft.assert_not_called()

    def test_missing(self):
        self.cleanup.side_effect=None
        with self.assertRaises(FileNotFoundError):self.finish()
        self.nft.assert_not_called()

    def test_peer_remains(self):
        self.docker.return_value='remaining'
        with self.assertRaisesRegex(ValueError,'quarantine'):self.finish()
        self.nft.assert_not_called()

    def test_removed(self):
        self.finish()
        self.assertEqual(self.nft.call_args_list[0].args,('delete','table','inet','handle','123'))
        self.assertTrue((self.out/'policy-removed').is_file())
