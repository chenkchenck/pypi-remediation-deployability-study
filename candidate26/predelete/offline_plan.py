"""Only the pinned synthetic graph. Never take an executable from an artifact."""
import base64,hashlib,json,os,stat
from snapshot import need

PINS={'3.11': '8c5ffc78ba3d3f9c67cdf698a6f98881c6d6a7b00ee034ac9599e11498cdea57', '3.12': '58c7b4bf0a2971f50367767c8bcaf61fd48f473e4b568d6a9873af11cefe9d7d', '3.13': 'ebbec31dc3c73a5d53c33dd0a6c2e868e9a112fd991617bedff8ac5bb4d367d3'}
IMAGES={'3.11': 'python@sha256:807598ca5fc229ee3c3df79960185d05138befcd43ebc337d0a0ac3d19612285', '3.12': 'python@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217', '3.13': 'python@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d'}
STAGES='metadata_verification artifact_acquisition artifact_integrity_verification compatibility_inspection build_and_installation import_smoke_test evidence_archival'.split()

def load(data,version='3.11'):
    need(hashlib.sha256(data).hexdigest()==PINS[version],'offline plan digest')
    plan=json.loads(data)
    need(plan['image']==IMAGES[version],'image mismatch')
    need(list(plan['commands'])==STAGES,'offline order')
    return plan

def provision(root,plan):
    expected={}
    for name,data in plan['files'].items():
        if 'sources' in plan and not name.startswith('consumer-'):continue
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
    hashes=audit(tree,{k:base64.b64decode(v,validate=True) for k,v in plan['files'].items()},next(v for v,image in IMAGES.items() if plan['image']==image))
    return dict(tree=tree,hashes=hashes)
