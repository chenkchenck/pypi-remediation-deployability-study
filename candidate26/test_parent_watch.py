import copy
import errno
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from parent_watch import observe_parent, verify, settle

MOUNT = '134 133 0:24 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw,nsdelegate'


class Parent(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)/'parent'
        self.root.mkdir()
        self.metrics = {'cgroup.stat':'nr_descendants 1\nnr_dying_descendants 0\n',
                        'cgroup.procs':'','pids.current':'1\n','memory.events':'oom 0\noom_kill 0\n',
                        'memory.events.local':'oom 0\noom_kill 0\n', 'pids.events':'max 0\n'}
        for name,value in self.metrics.items():
            (self.root/name).write_text(value)
        pre=dict(inode=self.root.stat().st_ino,t=time.monotonic(),children=['docker-anchor.scope'],
                 counters=dict(self.metrics, **{'pids.current':'1'}))
        self.r=dict(parent_start=pre, execution_id='test',anchor='anchor',parent='parent',hierarchy=MOUNT,
                    removed=True,admission_probe=True,parent_delta=dict(oom=0,oom_kill=0,max=1))
        mock=patch('parent_watch.hierarchy',return_value=MOUNT)
        mock.start()
        self.addCleanup(mock.stop)

    def collect(self, change=None):
        r=self.r
        with observe_parent(self.root,r) as read:
            r.update(admitted_at=time.monotonic(),released_at=time.monotonic())
            (self.root/'pids.events').write_text('max 1\n')
            (self.root/'cgroup.stat').write_text('nr_descendants 1\nnr_dying_descendants 1\n')
            post=r['parent_end']=copy.deepcopy(r['parent_start'])
            post['counters']['pids.events']='max 1'
            post['t']=time.monotonic()
            r['parent_watch']['after']=read()
            with patch('parent_watch.time.sleep',side_effect=change):
                settle(r, read)
            r['anchor_after']=dict(t=time.monotonic())

    def test_parent_bound_only(self):
        self.collect()
        self.assertEqual(verify(self.r),dict(interval='parent_only',leaf_terminal='INCONCLUSIVE',
                                             production_eligible=False,dying_after=1))

    def test_corrupt(self):
        self.collect()
        for keys,value,reason in [
            (['parent_delta','max'],True,'parent delta'),
            (['parent_watch','after','raw','pids.events'],'max 0','reading conflict'),
            (['parent_watch','after','raw','memory.events.local'],'oom 1\noom_kill 0','local parent'),
            (['parent_watch','after','raw','cgroup.procs'],'36\n','surviving tasks'),
            (['parent_watch','after','raw','cgroup.stat'],'nr_descendants 2','surviving tasks'),
            (['parent_watch','before','files','pids.events'],[self.root.stat().st_dev,2**60],'continuity'),
            (['parent_watch','before','mount'],MOUNT+',pids_localevents','local-only'),
            (['parent_watch','after','mount'],MOUNT+'x','continuity'),
            (['parent_watch','execution_id'],'different','stage binding'),
            (['admitted_at'],0,'admission span'),(['removed'],False,'teardown')]:
            with self.subTest(reason=reason):
                r=copy.deepcopy(self.r)
                obj=r
                for key in keys[:-1]:obj=obj[key]
                obj[keys[-1]]=value
                with self.assertRaisesRegex(ValueError,reason):verify(r)

    def test_replaced_directory(self):
        with self.assertRaisesRegex(ValueError,'parent replaced'):
            with observe_parent(self.root,self.r) as read:
                self.root.rename(self.root.with_name('old'))
                self.root.mkdir()
                read()
        self.assertEqual(self.r['parent_watch']['status'],'incomplete')

    def test_failure_releases_descriptors(self):
        count=len(os.listdir('/proc/self/fd'))
        for code in (errno.ENODEV,errno.ENOENT,errno.ESRCH,errno.EIO):
            with self.assertRaises(OSError):
                with observe_parent(self.root,self.r) as read:
                    with patch('parent_watch.os.pread',side_effect=OSError(code,'test')):
                        read()
            self.assertEqual(self.r['parent_watch']['errno'],code)
            self.assertEqual(len(os.listdir('/proc/self/fd')),count)
        with self.assertRaises(KeyboardInterrupt):
            with observe_parent(self.root,self.r):raise KeyboardInterrupt()
        self.assertEqual(self.r['parent_watch']['status'],'incomplete')
        self.assertEqual(len(os.listdir('/proc/self/fd')),count)

    def test_reclaimed_does_not_replace_leaf(self):
        self.collect(lambda delay: (self.root/'cgroup.stat').write_text(self.metrics['cgroup.stat']))
        w=self.r['parent_watch']
        self.assertEqual(w['recovery_state'],'parent_reclaimed')
        self.assertEqual(len(w['recovery']),1)
        self.assertEqual(verify(self.r)['leaf_terminal'],'INCONCLUSIVE')
        del w['recovery']
        with self.assertRaisesRegex(ValueError,'missing recovery'):
            verify(self.r)

    def test_pending_and_forged_close(self):
        self.collect()
        w=self.r['parent_watch']
        self.assertEqual(w['recovery_state'],'pending')
        self.assertEqual(len(w['recovery']),6)
        for path,value,reason in [('start',0,'chronology'),('parent',[1,2],'identity')]:
            r=copy.deepcopy(self.r)
            r['parent_watch']['close'][path]=value
            with self.assertRaisesRegex(ValueError,reason):
                verify(r)
        w['recovery_state']='parent_reclaimed'
        with self.assertRaisesRegex(ValueError,'recovery state'):
            verify(self.r)

    def test_dirty_start(self):
        (self.root/'cgroup.stat').write_text('nr_descendants 1\nnr_dying_descendants 1\n')
        with self.assertRaisesRegex(ValueError,'dirty baseline'):
            self.collect()
        self.assertNotIn('released_at', self.r)

    def test_late_counter(self):
        with self.assertRaisesRegex(ValueError,'parent reading conflict'):
            self.collect(lambda delay: (self.root/'pids.events').write_text('max 2\n'))
        self.assertEqual(self.r['parent_watch']['status'],'incomplete')
        self.assertEqual(self.r['parent_watch']['recovery'][0]['raw']['pids.events'],'max 2\n')

    def test_recompute_persisted_recovery(self):
        from parent_watch import review_recorded
        self.collect()
        result=review_recorded(self.r)
        self.assertEqual(result['recovery_state'],'pending')
        self.assertEqual(result['dying_at_close'],1)
        self.assertEqual(result['dying_controllers'],{})
        self.assertIs(result['production_eligible'],False)
        for change,reason in [
            (lambda w:w.pop('close'),'missing recovery'),
            (lambda w:w.update(status='incomplete'),'monitor incomplete'),
            (lambda w:w.update(recovery_state='parent_reclaimed'),'recovery state'),
            (lambda w:w['result'].update(leaf_terminal='PASS'),'review drift'),
            (lambda w:w.update(execution_id='foreign'),'stage binding'),
            (lambda w:w['before']['raw'].update({'memory.events':'oom 0\noom_kill 0\nmax 1'}),'counter reset')]:
            row=copy.deepcopy(self.r)
            change(row['parent_watch'])
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):
                review_recorded(row)

    def test_controller_close_inventory(self):
        self.collect()
        self.r['run_id'] = '123'
        with self.assertRaisesRegex(ValueError, 'missing controller accounting'):
            verify(self.r)
        watch = self.r['parent_watch']
        for point in [watch['before'], watch['after'], *watch['recovery'], watch['close']]:
            point['raw']['cgroup.stat'] += (
                'nr_dying_subsys_cpu 0\nnr_dying_subsys_pids 0\n'
                'nr_dying_subsys_memory %d\n' % (point is not watch['before']))
        self.assertEqual(verify(self.r)['leaf_terminal'], 'INCONCLUSIVE')
        raw = watch['close']['raw']
        original = raw['cgroup.stat']
        for change, reason in [
            ('', 'inventory drift'), ('nr_dying_subsys_memory 2\n', 'teardown conflict')
        ]:
            raw['cgroup.stat'] = original.replace('nr_dying_subsys_memory 1\n', change)
            with self.assertRaisesRegex(ValueError, reason):
                verify(self.r)
        raw['cgroup.stat'] = original.replace('nr_dying_descendants 1','nr_dying_descendants 0')
        with self.assertRaisesRegex(ValueError, 'teardown conflict'):
            verify(self.r)
