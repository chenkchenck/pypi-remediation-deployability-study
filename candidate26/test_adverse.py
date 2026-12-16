import unittest
from adverse import observations, stages, save
from pathlib import Path
from tempfile import TemporaryDirectory


def sample():
    common = dict(image='image', synthetic=True, commit='c', run_id='1', attempt='1', fingerprint='f')
    rows, logs = [], {}
    status = dict.fromkeys(stages,'passed')
    status[stages[7]] = 'failed'
    for index,s in enumerate(stages[:-1]):
        log = dict(execution_id=str(index), exit_code=int(index==7), measurement_tool_error=False,
                   stdout='VERIFIED_ARTIFACT_SHA256=xyz' if index==6 else '',
                   stderr='ImportError: synthetic-import-fault' if index==7 else '')
        rows.append(dict(common, **log, container=index, anchor=index, parent=index,
                         target_id='t',python_version='3.11', stage=s, state={'ExitCode':log['exit_code']}))
        logs[s] = log
    evidence = dict(stage_logs=logs,measurement_tool_error=False,artifact_sha256_verified_before_install=True,
                    layer_c_replay_verified=True)
    return dict(common,mode='import_error',key=['t','3.11','linux/amd64'],cleanup=True,records=rows,
                result=dict(failure_stage=stages[7], overall_status='failed',stage_status=status,
                            artifact_sha256='xyz',evidence_manifest=evidence))


class PipelineFaults(unittest.TestCase):
    def test_import_separate(self):
        result = observations(sample())
        self.assertEqual(result['installation_observed'],'passed')
        self.assertEqual(result['import_observed'],'failed')
        self.assertFalse(result['archival_stage_executed'])
        self.assertEqual(result['framework_archival_label'],'passed')

    def test_evidence_loss(self):
        for field,value,reason in [('run_id','2','binding'),('stderr','','log binding'),
                                   ('execution_id','0','duplicate execution_id')]:
            c = sample()
            c['records'][-1][field] = value
            with self.assertRaisesRegex(ValueError,reason):
                observations(c)
        c = sample()
        c['result']['evidence_manifest']['measurement_tool_error']=True
        with self.assertRaisesRegex(ValueError,'tool status'):
            observations(c)
        c = sample()
        c['records'].pop()
        with self.assertRaisesRegex(ValueError,'executed prefix'):
            observations(c)

    def test_no_overwrite(self):
        with TemporaryDirectory() as d:
            p = Path(d)/'log'
            save(p,sample())
            with self.assertRaises(FileExistsError):
                save(p,{})
