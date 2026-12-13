"""Independent input contracts for the fixed estimator. No change to its estimates."""
import collections as c
import math
from verify import check as require

def validate_design(rows):
    counts=c.Counter(r['target_id'] for r in rows)
    require(all(n==1 for n in counts.values()),'duplicate or empty ID')
    for x in rows:
        g=x['sampling_group']
        require(g in ('text_marker_census','stratified_nonflag'),'sampling_group')
        if g=='text_marker_census':
            require(float(x['design_weight'])==1,'certainty weight')
            continue
        n,N=int(x['stratum_n_h']),int(x['stratum_N_h'])
        require(n>0 and N>=n and (g!='text_marker_census' or n==N),'stratum sizes')
        require(math.isclose(float(x['design_weight']),N/n,rel_tol=1e-14),'design_weight')
def validate_binary(y,u):
    require(set(y)==set(u),'endpoint IDs')
    for t in y:
        for v in (y[t],u[t]):
            require(type(v) in (int,float) and v in (0,1),'nonbinary')
        require(u[t] or y[t]==0,'nonusable composite')

def validate_cohort(rows,original):
    validate_design(rows)
    ref={x['target_id']:x for x in original}
    require(len(ref)==len(rows)==len(original)==420,'frame size')
    groups=c.defaultdict(list)
    for row in rows:
        t=row['target_id']
        require(t in ref and all(row[k]==v for k,v in ref[t].items()),'P2 identity')
        n,N=int(row['stratum_n_h']),int(row['stratum_N_h'])
        require(math.isclose(float(row['inclusion_probability']),n/N,rel_tol=1e-14),'probability')
        marker=row['has_malware_text_marker']=='True'
        require(row['sampling_group']==('text_marker_census' if marker else 'stratified_nonflag'),'group')
        sid='text_marker_census' if marker else '|'.join(row[k] for k in ('year_cohort','source_class','branch_complexity'))
        require(sid==row['stratum_id'],'stratum')
        groups[sid].append(row)
    require(len(groups)==16 and len(groups['text_marker_census'])==41 and
            all(len(g)==int(g[0]['stratum_n_h']) for g in groups.values()) and
            sum(int(g[0]['stratum_N_h']) for g in groups.values())==4949,'allocation')

def validate_endpoints(cohort,merged,versions):
    domain={r['target_id']:int(r['usability_status']=='usable') for r in cohort}
    for py in versions:
        measured={r['target_id']:{'success':1,'failed':0}[r['install']] for r in merged if r['python_version']==py}
        require(len(measured)==385 and all(t in measured for t in domain if domain[t]),'observations')
        y={t:measured[t] if domain[t] else 0 for t in domain}
        validate_binary(y,domain)
