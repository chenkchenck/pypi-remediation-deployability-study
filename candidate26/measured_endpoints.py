"""Candidate input check, not an authorization service.

Caller must independently authenticate the host review and CSV before use.
Never infer validity from installation or import status.
"""
import re
from outcome_guard import PLATFORM, require, encode, sha


def verify_origin(rows, keys, index, trusted):
    """Expected pins come from the verifier, never the result archive."""
    from verify import IMAGES
    from runtime26 import fingerprint
    require(type(trusted) is dict and set(trusted)=={'commit','run_id','attempt','pairs'},
            'independent pins required')
    require(type(trusted['commit']) is str and re.fullmatch('[a-f0-9]{40}',trusted['commit'])
            and type(trusted['run_id']) is str and re.fullmatch('[1-9][0-9]*',trusted['run_id'])
            and trusted['attempt']=='1','run pins')
    pins=trusted['pairs']
    require(type(pins) is dict and set(pins)==set(keys),'pair inventory')
    seen=set()
    for key,row in zip(keys,rows,strict=True):
        host=index[key]
        require(all(host.get(k)==trusted[k] for k in ('commit','run_id','attempt')),
                'review origin')
        image=IMAGES[key[1]]
        require(host.get('fingerprint')==fingerprint and host.get('image')==image
                and row.get('image_digest')==image.split('@')[1],'environment identity')
        cell=host.get('cell_sha256')
        require(type(cell) is str and re.fullmatch('[a-f0-9]{64}',cell) and cell not in seen,
                'cell identity')
        seen.add(cell)
    for key,row in zip(keys,rows,strict=True):
        host=index[key]
        require(pins[key]==sha(encode([row,host])),'review pair digest')



def validate(cohort, rows, reviews, versions, *, trusted=None):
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
    verify_origin(rows,keys,index,trusted)
    stat_gate.validate_endpoints(cohort,rows,versions)
