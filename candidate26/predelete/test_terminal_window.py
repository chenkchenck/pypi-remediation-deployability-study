import unittest
from test_retained import trace
from receipt_diagnostics import terminal_window

class Window(unittest.TestCase):
    def test_bounds(self):
        tail=trace(30,20,4096,50)
        end=dict(begin=45,end=56,checked=58)
        parent=trace(60,10,8192,50)
        r=terminal_window(tail,end,parent)
        self.assertEqual(r['peak_read_to_delegate_min_ns'],10)
        self.assertEqual(r['peak_read_to_absence_max_ns'],24)
        self.assertTrue(r['cpu_consistent'])
        self.assertEqual(r['terminal'],'INCONCLUSIVE')
        for k,t in [('begin',42),('end',59),('checked',60)]:
            with self.subTest(k=k),self.assertRaisesRegex(ValueError,'deletion window'):
                terminal_window(tail,dict(end,**{k:t}),parent)

    def test_split(self):
        tail=trace(30,20,4096,50)
        parent=trace(60,10,8192,50)
        parent['entries'][5][2]='usage_usec 50\nuser_usec 49\nsystem_usec 1'
        r=terminal_window(tail,dict(begin=45,end=56,checked=58),parent)
        self.assertEqual(r['cpu_parent_minus_leaf_usec'],dict(usage_usec=0,user_usec=-1,system_usec=1))
        self.assertFalse(r['cpu_consistent'])
