import unittest
from host_intervals import partition

class Timings(unittest.TestCase):
    def setUp(self):
        self.row=dict(host_intervals=dict(begin=0,ready=2,checks_begin=4,client_end=10,end=16),
            anchor_before=dict(t=1),anchor_after=dict(t=15),monitor_started_at=3,admitted_at=5,
            release_requested_at=6,released_at=7,exit_observed_at=9,parent_end=dict(t=11),
            parent_watch=dict(before=dict(end=2),after=dict(start=12,end=13),close=dict(end=14)))

    def test_no_double_charge(self):
        parts=partition(self.row)
        self.assertEqual(sum(parts.values()),16)
        self.assertEqual(parts['admission_checks'],3)
        self.assertEqual(parts['recovery_recheck'],1)
        self.assertEqual(parts['start_until_observed'],1)

    def test_missing_or_invalid(self):
        t=self.row['host_intervals']
        for x in (2,5.5,float('nan'),True):
            t['checks_begin']=x
            with self.subTest(x=x),self.assertRaisesRegex(ValueError,'host timeline'):
                partition(self.row)
        del t['checks_begin']
        with self.assertRaises(KeyError):partition(self.row)

    def test_sequence_rejects_reuse_and_rewritten_cost(self):
        from host_intervals import review_sequence
        row=self.row
        row['host_seconds']={k:float(v) for k,v in partition(row).items()}
        self.assertEqual(sum(review_sequence([row]).values()),16)
        with self.assertRaisesRegex(ValueError,'overlapping'):
            review_sequence([row,row])
        row['host_seconds']['anchor_setup']=0.0
        with self.assertRaisesRegex(ValueError,'cost mismatch'):
            review_sequence([row])
