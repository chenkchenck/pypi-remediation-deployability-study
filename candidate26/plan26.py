"""Freeze deterministic subshards without reading installation outcomes."""
import csv,hashlib,json,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'audit25'))
import run
from verify import ROOT,P2,extract,check,rows,digest,VERSIONS

def plan():
    check(digest(ROOT/P2)=='0c67c1c3badf7ba15f90205fa7a1d8718bcaeff9fbec8c91723f1b756b087617','P2')
    check(digest(ROOT/'docs/STAGE2_V0225_SAP.md')=='bf800925806491720e435eb5d91ca3d2c2190be7b8986623a247001a37422cd8','SAP')
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        run.release=root/'release'
        extract(run.release)
        run.pkg=run.release/'package'
        full=run.plan(root/'full')
        pilot=run.selection(root/'pilot')
        status={r['target_id']:r['usability_status'] for r in rows(ROOT/P2)}
        check(len(full)==1155 and len(pilot)==36 and pilot<=full,'plan')
        check(sum(status[t]=='yanked_release' for t,v,p in full)==6,'sensitivity')
        result={'pilot':sorted(pilot),'shards':{}}
        for version in VERSIONS:
            keys=sorted(k for k in full if k[1]==version)
            for i in range(2):
                result['shards'][version+'-'+str(i)]=[(*k,status[k[0]]) for k in keys[i::2]]
        return result
if __name__=='__main__':
    Path(sys.argv[1]).write_text(json.dumps(plan(),sort_keys=True,indent=1))
