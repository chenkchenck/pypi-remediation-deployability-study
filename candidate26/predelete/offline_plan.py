"""Only the pinned synthetic graph. Never take an executable from an artifact."""
import base64,hashlib,json,os,stat
from snapshot import need

PIN='8c5ffc78ba3d3f9c67cdf698a6f98881c6d6a7b00ee034ac9599e11498cdea57'
STAGES='metadata_verification artifact_acquisition artifact_integrity_verification compatibility_inspection build_and_installation import_smoke_test evidence_archival'.split()

def load(data):
    need(hashlib.sha256(data).hexdigest()==PIN,'offline plan digest')
    plan=json.loads(data)
    need(list(plan['commands'])==STAGES,'offline order')
    return plan

def provision(root,plan):
    expected={}
    for name,data in plan['files'].items():
        key=('cache' if name.startswith('consumer-') else 'offline_cache')+'/'+name
        raw=base64.b64decode(data,validate=True)
        with (root/key).open('xb') as f:f.write(raw)
        (root/key).chmod(0o444)
        expected[key]=hashlib.sha256(raw).hexdigest()
    return expected

def read(path):
    s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=65536,'fixture file')
    with os.fdopen(os.open(path,os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK),'rb') as f:
        need(os.path.samestat(s,os.fstat(f.fileno())),'fixture identity')
        data=f.read(65537)
        need(len(data)==s.st_size,'fixture size')
        return data

def verify_inputs(root,expected):
    actual={str(p.relative_to(root)):hashlib.sha256(read(p)).hexdigest()
            for k in ('cache','offline_cache') for p in (root/k).iterdir()}
    need(actual==expected,'fixture inputs')
    return actual

def site(root,plan):
    from installed_chain import audit
    tree=dict(dirs=[],files={})
    def visit(folder,depth):
        for path in sorted(folder.iterdir()):
            s=path.lstat()
            key=str(path.relative_to(root/'site'))
            need(len(tree['files'])+len(tree['dirs'])<40 and s.st_uid==65534,'site bounds')
            if stat.S_ISDIR(s.st_mode):
                need(depth==0,'site depth')
                tree['dirs'].append(key)
                visit(path,depth+1)
            else:
                tree['files'][key]=base64.b64encode(read(path)).decode()
    visit(root/'site',0)
    hashes=audit(tree,{k:base64.b64decode(v,validate=True) for k,v in plan['files'].items()},'3.11')
    return dict(tree=tree,hashes=hashes)
