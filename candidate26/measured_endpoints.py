"""Candidate input check, not an authorization service.

Caller must independently authenticate the host review and CSV before use.
Never infer validity from installation or import status.
"""
from outcome_guard import PLATFORM, require


def validate(cohort, rows, reviews, versions):
    import stat_gate
    require(tuple(versions)==('3.11','3.12','3.13'),'versions')
    expected={(r['target_id'],v,PLATFORM) for r in cohort
              if r['usability_status'] in ('usable','yanked_release') for v in versions}
    keys=[(r['target_id'],r['python_version'],r['platform_profile']) for r in rows]
    require(len(keys)==len(expected)==1155 and set(keys)==expected,'endpoint matrix')
    index={tuple(r['key']):r for r in reviews}
    require(len(index)==len(reviews) and set(index)==expected,'review matrix')
    for key,row in zip(keys,rows,strict=True):
        host=index[key]
        require(host.get('measurement_validity')=='valid' and
                host.get('infrastructure_error') is False and
                host.get('production_eligible') is True and host.get('issues')==[],
                'endpoint validity')
        for field in ('measurement_validity','infrastructure_error'):
            if field in row:
                require(type(row[field]) is type(host[field]) and row[field]==host[field],
                        'endpoint validity')
        value=host.get('statistical_endpoint')
        require(type(value) is int and value in (0,1) and
                row['install']==host.get('install')==('success' if value else 'failed'),
                'endpoint disagreement')
    stat_gate.validate_endpoints(cohort,rows,versions)
