"""Cross-cell substitutions at the common measurement boundary."""
import unittest
from measurement_review import verify_batch

def batch():
    cells={}
    for i in ('a','b'):
        cell=dict(commit='c',run_id='1',attempt='1',fingerprint='f',synthetic=True,
                  key=[i,'3.11','linux/amd64'])
        cell['records']=[dict(container=i+'-container',anchor=i+'-anchor',
                              parent=i+'-parent',execution_id=i+'-execution')]
        cells[i,'3.11','linux-x86_64-glibc-container']=cell
    return cells

class Batch(unittest.TestCase):
    def test_control(self):
        verify_batch(batch())

    def test_reuse(self):
        for field in ('container','anchor','parent','execution_id'):
            with self.subTest(field=field):
                cells=batch()
                a,b=[c['records'][0] for c in cells.values()]
                b[field]=a[field]
                with self.assertRaisesRegex(ValueError,'host identity'):
                    verify_batch(cells)

    def test_role_swap(self):
        cells=batch()
        a,b=[c['records'][0] for c in cells.values()]
        b['anchor']=a['container']
        with self.assertRaisesRegex(ValueError,'host identity'):
            verify_batch(cells)

    def test_baseline(self):
        for field in ('commit','run_id','attempt','fingerprint'):
            with self.subTest(field=field):
                cells=batch()
                list(cells.values())[1][field]='changed'
                with self.assertRaisesRegex(ValueError,'batch baseline'):
                    verify_batch(cells)
