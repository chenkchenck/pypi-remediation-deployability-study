import json,zipfile,hashlib
from pathlib import Path
def sha(data):return hashlib.sha256(data).hexdigest()
def require(ok,msg):
    if not ok:raise ValueError(msg)
import os
version=os.environ['VERSION']
pins={'3.11': '8c5ffc78ba3d3f9c67cdf698a6f98881c6d6a7b00ee034ac9599e11498cdea57', '3.12': '58c7b4bf0a2971f50367767c8bcaf61fd48f473e4b568d6a9873af11cefe9d7d', '3.13': 'ebbec31dc3c73a5d53c33dd0a6c2e868e9a112fd991617bedff8ac5bb4d367d3'}
raw=Path('raw')
meta,=raw.glob('*.artifacts.json')
a,=[a for a in json.loads(meta.read_bytes())['artifacts'] if a['name']=='synthetic-predelete-'+version]
run=a['workflow_run']['id']
commit=a['workflow_run']['head_sha']
require(commit=='881a33745dbe7139f06728b9124020ecde142c81','commit')
with zipfile.ZipFile('source.zip') as s, zipfile.ZipFile(raw/(str(a['id'])+'.zip')) as z:
    require(s.comment.decode()==commit and s.testzip() is None,'source')
    files={}
    for line in z.read('pins').decode().splitlines():
        h,path=line.split()
        require(path not in files,'duplicate pin')
        files[path]=h
        if path=='plan.json':
            require(sha(Path('plan-'+version+'.json').read_bytes())==h==pins[version],'plan')
        elif path=='closed.json':require(sha(Path('closed-'+version+'.json').read_bytes())==h=={'3.11': '23d2598ff38b94a4669b3c411f6c7a620d978fce02a4c59a853234a98ed1c3b0', '3.12': 'f9c2fe076c75facb6d612a131ab3c3c6be64ee728af158f0d1efaa0c5d9c262e', '3.13': 'd5083eca2857988192d670801b220b3bbd9db238cc380d32e932258478ed14dc'}[version],'proxy plan')
        elif path.startswith('/usr/bin/'):
            require(json.loads(z.read('supervisor'))['pins'][path]==h,'binary')
        else:
            src="candidate26/"+path[3:] if path in ("../request_window.py","../proxy_contract.py","../joined_origin.py","../installed_chain.py","../dependency_chain.py","../report_guard.py","../admission26.py","../cell26.py","../volume_guard.py","../scope26.py","../runtime26.py","../resources.json","../resource_contract.py","../mount_audit.py","../anchor_ready.py","../admission_probe.py") else 'candidate26/predelete/'+path
            require(sha(s.read(src))==h,src)
    require(len(files)==35,'inventory')
    print(run,commit,sha(Path('source.zip').read_bytes()),len(files),'pins')
