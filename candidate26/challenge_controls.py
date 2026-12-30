"""Perturb copies, rehash outer ZIP deliberately to exercise the inner contract."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json,zipfile,hashlib
from replay_controls import replay
from stage_review import require
def check(root):
    for proxy,aid,rid,pin in [
     (True,18202642491,52658333555,'379a3f28bea91dc807bede7de715066666f1cd1559b3f534edebe23c0162033a'),
     (False,18202631335,52658333504,'8b7f8385bfe49fc46be47fdcc8a21c45d2f834871fa2ac498c44a093b89ae341')]:
        src=root/(str(aid)+'.zip')
        commit='0372c3e983ef4f2deec37912d247467ac2e024c8'
        print('control',aid,replay(src,pin,commit,rid,proxy=proxy))
        report='joined-export/measurement.json' if proxy else 'adverse/diagnostic.review.json'
        with zipfile.ZipFile(src) as z, TemporaryDirectory() as tmp:
            p=Path(tmp)/'simulation.zip'
            blobs={n:z.read(n) for n in z.namelist()}
            modes=['extra_decision','extra_endpoint']
            if not proxy:modes+=['exit','bool','missing','wrong','extra','cell_bytes','audit_bytes','extra_file']
            for mode in modes:
                d=json.loads(blobs[report])
                key='3.11-control.json'
                patch={}
                if mode=='extra_decision':d['decision']='GO'
                if mode=='extra_endpoint':d['statistical_endpoint']=1
                if mode=='exit':d['export_exit']=1
                if mode=='bool':d['export_exit']=False
                if mode=='missing':del d['files'][key]
                if mode=='wrong':d['files'][key]='0'*64
                if mode=='extra':d['files']['unlisted']='0'*64
                if mode=='audit_bytes':
                    n='adverse/3.11-control.audit.json'
                    patch[n]=blobs[n]+b' '
                if mode=='cell_bytes':
                    n='adverse/'+key
                    patch[n]=blobs[n]+b' '
                    a='adverse/3.11-control.audit.json'
                    audit=json.loads(blobs[a])
                    audit['archive_sha256']=hashlib.sha256(patch[n]).hexdigest()
                    patch[a]=json.dumps(audit).encode()
                if mode=='extra_file':patch['adverse/unlisted.json']=b'{}'
                patch[report]=json.dumps(d).encode()
                with zipfile.ZipFile(p,'w') as out:
                    for n,b in (blobs|patch).items():out.writestr(n,b)
                try:replay(p,hashlib.sha256(p.read_bytes()).hexdigest(),commit,rid,proxy=proxy)
                except ValueError as exc:
                    require(str(exc)==('cell inventory' if mode=='extra_file' else 'export'),str(exc))
                    print(aid,mode,'rejected',exc)
                else:
                    print(aid,mode,'accepted')
                    raise ValueError('unexpected acceptance')

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    check(parser.parse_args().root)
