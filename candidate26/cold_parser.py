"""Parse only a captured report using the independently checked frozen host code."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from onefile import pinned
from request_window import require,unique

READ = """
import json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from stage2_framework.host_runner import ContainerSandboxRunner
path=Path(sys.argv[2])
runner=ContainerSandboxRunner('docker',path.parent,path.parent)
print(json.dumps(runner._parse_pip_report_file(path),allow_nan=False))
"""


def parse(raw,ip):
    from rehearsal import extract,verify
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp).resolve()
        release=root/'release'
        extract(release)
        verify(release)
        path=root/'pip_report.json'
        path.write_bytes(raw)
        result=subprocess.run([sys.executable,'-ISB','-c',READ,str(release/'package/src'),str(path)],
            cwd=root,stdout=subprocess.PIPE,check=True,timeout=15)
        verify(release)
        require(path.read_bytes()==raw,'parser input drift')
    deps,status,error,message=json.loads(result.stdout,object_pairs_hook=unique)
    require(status=='ok' and error is False and message=='','frozen parser status')
    url,_,sha=pinned(False)
    expected=dict(name='packaging',version='24.2',filename=url.split('/')[-1],kind='runtime',
                  sha256=sha,url='http://'+ip+':18080/'+url[8:])
    require(deps==[expected],'frozen dependency mismatch')
    return deps
