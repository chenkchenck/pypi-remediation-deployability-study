"""Check the five user-supplied GPT13 mutations and a failed archive."""
import tempfile
from pathlib import Path
import run,stat_gate
from verify import check,read,write,digest

def exercise(i):
    rows=[dict(target_id='c',sampling_group='text_marker_census',design_weight=1)]+[
        dict(target_id=str(j),sampling_group='stratified_nonflag',stratum_id='h',
             stratum_N_h=8,stratum_n_h=4,design_weight=2) for j in range(4)]
    u=dict(zip(['c','0','1','2','3'],[1,1,0,1,1]))
    y=dict(zip(u,[1,1,0,0,1]))
    if i==1:rows[1]['design_weight']=7
    if i==2:y['0']=2
    if i==3:y['1']=1
    if i==4:rows[0]['sampling_group']='typo'
    if i==5:rows.append(rows[0])
    stat_gate.validate_design(rows)
    stat_gate.validate_binary(y,u)

def test():
    for i,expected in enumerate(['','design_weight','nonbinary','nonusable composite','sampling_group','duplicate or empty ID']):
        reason=''
        try:exercise(i)
        except ValueError as exc:reason=str(exc)
        check(reason==expected,'STAT case '+str(i))
        print('STAT-%02d'%i,reason or 'positive control','PASS')
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        evidence=root/'evidence'
        bad=evidence/'site_mounts/rdiffweb/error_log.2015-11-19T07:27:46-05:00.data'
        bad.parent.mkdir(parents=True)
        bad.write_bytes(b'fixture')
        bad.with_name('broken').symlink_to('missing')
        write(evidence/run.raw,dict(target_id='example',python_version='3.13',failure_category='unknown'))
        before=digest(evidence/run.raw)
        run.preserve(evidence,root)
        check(not bad.exists() and read(evidence/'site_mounts.json')['rdiffweb/'+bad.name]==digest(root/'site_mounts/rdiffweb'/bad.name),'unsafe member')
        check(digest(evidence/run.raw)==before and read(evidence/'diagnostic.json')['categories']=={'unknown':1},'failure lost')
        check(not any(':' in p.name for p in evidence.rglob('*')),'colon')
        print('portable evidence and raw failure preservation PASS')
if __name__=='__main__':test()
