"""Link raw host observations and frozen exports. No production authority."""
from diagnose import diagnose
from outcome_guard import STAGES, PLATFORM, projection, review, require
from stage_review import digest, review_stage


def combine(cell, result, source_hash, *, proxy):
    """Only for the two controlled synthetic paths. Recompute host verdicts."""
    export = projection(result, source_hash)
    key = [result['target_id'], result['python_version'], PLATFORM]
    require(cell['synthetic'] is True and cell['attempt']=='1' and
            cell['key']==key[:2]+['linux/amd64'] and
            result['image_digest']==cell['image'].split('@')[1], 'scope or image')
    ev = result['evidence_manifest']
    logs = ev['stage_logs']
    reasons = ev['measurement_tool_error_reasons']
    require(type(reasons) is list and all(type(x) is str and x.strip() for x in reasons)
            and bool(reasons) is ev['measurement_tool_error'], 'tool reason disagreement')
    rows = cell['records']
    require([r['stage'] for r in rows]==list(STAGES[:len(logs)]), 'host prefix')
    issues = set()
    checks = []
    for r in rows:
        name = r['stage']
        log = logs[name]
        state = r['state']
        require(all(r[k]==cell[k] for k in ('commit','run_id','attempt','image','fingerprint'))
                and r['synthetic'] is True and r['target_id']==key[0] and r['python_version']==key[1]
                and type(state['ExitCode']) is int and state['ExitCode']==log['exit_code']
                and type(state['OOMKilled']) is bool
                and all(type(log[k]) is str and log[k]==r[k] for k in ('execution_id','stdout','stderr')),
                'host log binding')
        # Do not let a successful export mask a contrary host-side diagnosis.
        reported = r.get('failure_category')
        if reported is not None:
            require(type(reported) is str and reported.strip() and
                    name == result['failure_stage'] and reported == result['failure_category'],
                    'host category conflict')
        if any(r.get(k) for k in ('monitor_error','measurement_tool_error','audit_integrity_error')):
            issues.add('invalid_host_measurement')
        check = review_stage(r,cell['cleanup'])
        if check['measurement_validity']=='invalid':
            issues.add('invalid_host_measurement')
        report = 'not_applicable'
        if name==STAGES[4]:
            report = 'ok' if not log['exit_code'] else 'not_expected_on_nonzero_exit'
        if log['report_parse_status']!=report:
            issues.add('report_integrity')
        audit = 'ok' if proxy and name in STAGES[4:6] else 'not_applicable'
        if log['audit_status']!=audit:
            issues.add('audit_integrity')
        # Keep observations at their source stage, even if a later stage failed.
        # Global proxy events stay at cell level until individually attributed.
        category = result['failure_category'] if name==result['failure_stage'] else None
        diagnostic = diagnose(dict(failure_stage=name,failure_category=category,
            evidence_manifest=dict(stage_logs={name:log})),state['OOMKilled'])
        diagnostic.pop('failure_stage')  # stage here denotes observation, not failure
        if {'ENOSPC','runtime_confirmed_oom'}.intersection(diagnostic['failure_causes']):
            issues.add('invalid_host_measurement')
        checks.append(dict(stage=name,execution_id=r['execution_id'],log_sha256=digest(log),
                           diagnostic=diagnostic,host=check))
    require(type(ev['network_denied_events']) is list, 'denial inventory')
    if ev['network_denied_events']:
        issues.add('unexpected_proxy_denial')
    if reasons:
        issues.add('measurement_tool_error')
    if result['failure_category'] in ('infrastructure_error','cache_incomplete'):
        issues.add(result['failure_category'])
    diagnosis = diagnose(result,rows[-1]['state']['OOMKilled'])
    signals = {flag for c in checks for flag in c['host']['signals']}
    signals.update(flag for c in checks for flag in c['diagnostic']['failure_causes'])
    return dict(rule='synthetic-measurement-v2',key=key,cell_sha256=digest(cell),diagnosis=diagnosis,
                commit=cell['commit'],run_id=cell['run_id'],attempt=cell['attempt'],
                image=cell['image'],fingerprint=cell['fingerprint'],stages=checks,
                original_category=diagnosis['original_category'],failure_stage=result['failure_stage'],
                diagnostic_signals=sorted(signals.union(diagnosis['failure_causes'])),
                tool_reasons=reasons,issues=sorted(issues),production_eligible=False,
                build=export['build'],install=export['install'],import_smoke_test=export['import_smoke_test'],
                measurement_validity='invalid' if issues else 'INCONCLUSIVE', statistical_endpoint=None)


def verify_batch(cells):
    """Require one baseline and distinct host witnesses across the whole export."""
    require(bool(cells), 'empty batch')
    seen = set()
    baseline = None
    for cell in cells.values():
        identity = tuple(cell[k] for k in ('commit','run_id','attempt','fingerprint'))
        if baseline is None:
            baseline = identity
        require(all(type(x) is str and x.strip() for x in identity)
                and identity == baseline, 'batch baseline')
        for row in cell['records']:
            for field in ('container','anchor','parent','execution_id'):
                token = row[field]
                require(type(token) is str and token.strip() and token not in seen,
                        'host identity reuse or missing value')
                seen.add(token)


def evaluate(cells, source, table, *, proxy):
    verify_batch(cells)
    field = 'pipeline' if proxy else 'result'
    records = {k:c[field] for k,c in cells.items()}
    report = review(source,table,records)
    observations = []
    for k,c in sorted(cells.items()):
        result = combine(c,records[k],report['source_sha256'],proxy=proxy)
        require(tuple(result['key'])==k, 'review key')
        expected = ['measurement_tool_error','report_integrity'] if not proxy and c['mode']=='lost_report' else []
        require(result['issues']==expected and
                not set(result['diagnostic_signals'])-{'leaf_terminal_unproven','leaf_read_loss'},
                'unexpected measurement anomaly')
        observations.append(result)
    report['measurement_reviews'] = observations
    return report
