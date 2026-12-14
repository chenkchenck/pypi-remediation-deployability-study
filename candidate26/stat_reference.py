"""Independent synthetic calculations on P2 design fields only. No installation data."""
import csv,hashlib,itertools,json,math,sys,tempfile
from collections import defaultdict
from pathlib import Path
import numpy as np
from scipy.stats import t
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'audit25'))
from verify import ROOT,P2,rows,extract,check,digest
from stat_gate import validate_binary,validate_cohort

def reference(data,outcome,domain,paired):
    w=np.array([float(x['design_weight']) for x in data])
    den=w@domain
    theta=w@(domain*outcome)/den
    residual=domain*(outcome-theta)
    by=defaultdict(list)
    for j,row in enumerate(data):
        if row['sampling_group']=='stratified_nonflag':by[row['stratum_id']].append(j)
    terms=[]
    for ids in by.values():
        n=len(ids)
        N=int(data[ids[0]]['stratum_N_h'])
        terms.append(((N/den)**2*(1-n/N)*np.var(residual[ids],ddof=1)/n,n-1))
    var=sum(v for v,d in terms)
    if var<=1e-28:return theta,0,0,None
    df=var**2/sum(v*v/d for v,d in terms)
    interval=t.interval(.95,df,loc=theta,scale=np.sqrt(var))
    return theta,var,df,interval if paired else np.clip(interval,0,1)

def main(dest):
    check(digest(ROOT/P2)=='0c67c1c3badf7ba15f90205fa7a1d8718bcaeff9fbec8c91723f1b756b087617','P2')
    data=rows(ROOT/P2)
    validate_cohort(data,data)
    with tempfile.TemporaryDirectory() as td:
        release=Path(td)/'release'
        extract(release)
        sys.path.insert(0,str(release/'package/src'))
        from stage2_framework import statistics as m
        ids=[x['target_id'] for x in data]
        u=np.array([int(x['usability_status']=='usable') for x in data])
        mapping=lambda y:dict(zip(ids,map(int,y)))
        ys={v:u*np.array([hashlib.sha256((i+v).encode()).digest()[0]%2 for i in ids]) for v in ('3.11','3.12','3.13')}
        for y in ys.values():validate_binary(mapping(y),mapping(u))
        output=[]
        for a,b in [(k,None) for k in ys]+list(itertools.combinations(ys,2))+[('3.11','3.11')]:
            y=ys[b]-ys[a] if b else ys[a]
            actual=m.estimate_paired_difference(data,mapping(ys[a]),mapping(ys[b]),mapping(u)) if b else m.estimate_single_environment(data,mapping(y),mapping(u))
            for domain,label in [(np.ones(len(u)),'end_to_end_paired_diff' if b else 'end_to_end'),
                                 (u,'conditional_domain_paired_diff' if b else 'conditional_on_metadata_usable')]:
                est,var,df,ci=reference(data,y,domain,b is not None)
                r=actual[label]
                np.testing.assert_allclose([est,var,df],[r[k] for k in ('estimate','variance','df_satterthwaite')],rtol=1e-10,atol=1e-13)
                if ci is None:check(r['ci95'] is None,'degenerate')
                else:np.testing.assert_allclose(ci,r['ci95'],atol=1e-9,rtol=0)
                output.append(['synthetic',a,b,label,est,var,df,*(ci if ci is not None else ['','']),'sample_degenerate' if ci is None else 'regular'])
        with dest.open('w') as f:
            w=csv.writer(f)
            w.writerow('scope A B endpoint estimate variance df lower upper status'.split())
            w.writerows(output)
        print('synthetic only',len(output),'comparisons PASS. Certainty contribution zero by design; identical pairs degenerate.')
if __name__=='__main__':main(Path(sys.argv[1]))
