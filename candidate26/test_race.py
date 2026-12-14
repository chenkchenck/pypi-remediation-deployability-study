import errno,json,unittest
from unittest.mock import patch,Mock
import runtime26 as rt
class Race(unittest.TestCase):
    def simulate(self,code,prior=True,**state):
        self.r={}
        cid='a'*64
        waiter=Mock()
        waiter.poll.side_effect=[None,None,0]
        waiter.wait.return_value=0
        data={'memory.events':'oom 0\noom_kill 0','pids.events':'max 0'}
        def read(p):
            if p.name=='cgroup':return '0::/docker-'+cid+'.scope'
            if not prior or self.r['samples']:raise OSError(code,'fixture')
            return data.get(p.name,'1')
        info={'Id':cid,'State':dict(Status='exited',Running=False,Pid=0,ExitCode=0,OOMKilled=False,Error='')}
        info['State'].update(state)
        with patch.object(rt.Path,'read_text',read),patch.object(rt,'cmd',side_effect=['42',json.dumps([info])]),patch.object(rt.sp,'Popen',return_value=waiter),patch.object(rt.time,'sleep'):
            rt.observe(cid,rt.Path('/tmp'),self.r,5)
    def test_teardown(self):
        for e in [errno.ENODEV,errno.ENOENT,errno.ESRCH]:
            self.simulate(e)
            self.assertEqual(self.r['read_errno'],e)
            self.assertEqual(self.r['terminal_events'],'INCONCLUSIVE')
    def test_live_loss(self):
        with self.assertRaisesRegex(RuntimeError,'monitor'):self.simulate(errno.ENODEV,Running=True)
    def test_empty(self):
        with self.assertRaisesRegex(RuntimeError,'no host samples'):self.simulate(errno.ENODEV,False)
    def test_io(self):
        for e in [errno.EIO,errno.EACCES]:
            with self.assertRaises(OSError) as caught:self.simulate(e)
            self.assertEqual(caught.exception.errno,e)
    def test_event_reset(self):
        with self.assertRaisesRegex(ValueError,'discontinuity'):
            rt.deltas([dict(metrics={'memory.events':'oom 0\noom_kill 0','pids.events':'max '+str(n)}) for n in (1,0)])
