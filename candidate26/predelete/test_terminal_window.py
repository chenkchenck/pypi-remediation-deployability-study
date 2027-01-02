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

    def test_live_cpu_peer(self):
        from receipt_diagnostics import verify_cpu_peers
        before,after=trace(1,10,0,0),trace(60,10,8192,51)
        early,start=trace(15,20,0,1),trace(30,20,4096,50)
        for t in (early,start):
            t['cpu_peer']=[before['group'],before['entries'][5][1],*t['entries'][5][2:]]
        verify_cpu_peers(before,early,start,after)
        for pos,value in [(0,[31,20]),(1,[31,17]),(2,after['entries'][5][2].replace('51','52')),(3,59)]:
            peer=start['cpu_peer'].copy()
            peer[pos]=value
            with self.assertRaises(ValueError):
                verify_cpu_peers(before,early,dict(start,cpu_peer=peer),after)
        del early['cpu_peer']
        with self.assertRaisesRegex(ValueError,'live CPU peer'):
            verify_cpu_peers(before,early,start,after)
