"""Historical diagnostics only. See PROTOCOL.md for fixed sampling rule."""
import csv,hashlib,json,sys
from pathlib import Path
from review import classify,require
sha=lambda b:hashlib.sha256(b).hexdigest()
def audit(comparison,review,dest):
    with comparison.open(encoding='utf-8-sig') as f:
        previous=list(csv.DictReader(f))
    output=[]
    for version in ('3.11','3.12','3.13'):
        old=[r for r in previous if r['python_version']==version]
        exclude={r['target_id'] for r in old}
        raw=review/('full'+version.replace('.',''))/'stage2_results_shard0.jsonl'
        data=raw.read_bytes()
        require({r['raw_sha256'] for r in old}=={sha(data)},'source')
        records={}
        for n,line in enumerate(data.splitlines(keepends=True),1):
            row=json.loads(line)
            t=row['target_id']
            require(t not in records and row['python_version']==version,'identity')
            records[t]=n,line,row
        require(len(records)==385 and exclude<=records.keys(),'coverage')
        rank=lambda t:sha(f'rc2-control|{version}|{t}'.encode())
        for t in sorted(records.keys()-exclude,key=rank)[:4]:
            n,line,row=records[t]
            output.append(dict(target=t,python=version,line=n,line_sha256=sha(line),rank=rank(t),
                label_source='historical unadjudicated',**classify(row,[])))
    require(len(output)==12,'controls')
    dest.write_text(json.dumps(output,indent=2))
if __name__=='__main__':audit(*map(Path,sys.argv[1:]))
