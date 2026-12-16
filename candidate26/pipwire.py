"""Fixed synthetic download-only client. No imports or installation of retrieved files."""
import hashlib
import ipaddress
import json
from onefile import SIZE,SHA256,URL,require

CLIENT="""import hashlib,http.client,json,os,pathlib,subprocess,sys
ip,path,pin,size=sys.argv[1:]
c=http.client.HTTPConnection(ip,18080,timeout=15)
try:
    c.request('GET','/synthetic-denied')
    response=c.getresponse()
    body=response.read(4096)
    print(json.dumps(dict(status=response.status,bytes=len(body),digest=hashlib.sha256(body).hexdigest())),flush=True)
    if response.status!=403:raise RuntimeError('denial')
finally:
    c.close()
for i,expected in enumerate((pin,pin,('0' if pin[0]!='0' else '1')+pin[1:])):
    dest=pathlib.Path('/tmp')/('check-'+str(i))
    dest.mkdir(mode=0o700)
    url='http://'+ip+':18080'+path+'#sha256='+expected
    args=['-I','-B','-m','pip','--isolated','--disable-pip-version-check','--no-input','download',
          '--no-cache-dir','--no-index','--no-deps','--require-hashes','--only-binary=:all:',
          '--progress-bar','off','--retries','0','--timeout','40','--trusted-host',ip,'--dest',str(dest),url]
    proc=subprocess.run([sys.executable,*args],capture_output=True,timeout=50)
    files={}
    for p in dest.iterdir():
        if p.is_symlink() or not p.is_file() or p.stat().st_size>int(size):raise RuntimeError('unexpected payload')
        files[p.name]=hashlib.sha256(p.read_bytes()).hexdigest()
    print(json.dumps(dict(index=i,args=args,code=proc.returncode,stdout=proc.stdout.decode(),
                          stderr=proc.stderr.decode(),files=files)),flush=True)
    if i<2 and (proc.returncode or files!={path.split('/')[-1]:pin}):raise RuntimeError('download')
    if i==2 and (not proc.returncode or files):raise RuntimeError('mismatch accepted')
"""


def command(ip):
    addr=ipaddress.IPv4Address(ip)
    require(addr.is_private and not addr.is_loopback and not addr.is_link_local and not addr.is_unspecified,
            'internal proxy')
    return ['python','-I','-S','-B','-c',CLIENT,ip,'/'+URL[8:],SHA256,str(SIZE)]


def verify(output,ip):
    first,*rows=[json.loads(x) for x in output.splitlines()]
    require(first['status']==403 and len(rows)==3,'sequence')
    for i,row in enumerate(rows):
        expected=SHA256 if i<2 else ('1' if SHA256.startswith('0') else '0')+SHA256[1:]
        url='http://'+ip+':18080/'+URL[8:]+'#sha256='+expected
        require(row['index']==i and row['args']==['-I','-B','-m','pip','--isolated','--disable-pip-version-check',
                '--no-input','download','--no-cache-dir','--no-index','--no-deps','--require-hashes',
                '--only-binary=:all:','--progress-bar','off','--retries','0','--timeout','40',
                '--trusted-host',ip,'--dest','/tmp/check-'+str(i),url],'command drift')
        if i<2:
            require(row['code']==0 and row['files']=={URL.split('/')[-1]:SHA256},'positive control')
        else:
            require(row['code']==1 and not row['files'] and expected in row['stderr'] and SHA256 in row['stderr']
                    and 'DO NOT MATCH THE HASHES' in row['stderr'],'hash rejection')
    return hashlib.sha256(CLIENT.encode()).hexdigest()
