"""Trusted synthetic local build. No network or downloaded source."""
import json,os,pathlib,shutil,subprocess,sys,time
time.sleep(1)
assert os.getuid()==65534 and os.statvfs('/').f_flag & os.ST_RDONLY
assert os.listdir('/sys/class/net')==['lo']
assert sys.version.split()[0].startswith(sys.argv[1]+'.')
p=pathlib.Path('/tmp')
assert os.environ['TMPDIR']==os.environ['HOME']==os.getcwd()=='/tmp'
for d in ['/tmp','/mnt/site','/mnt/stage2_report']:
    assert os.stat(d).st_dev==p.stat().st_dev
    pathlib.Path(d,'sample').write_text('synthetic')
for tool in ['c','rust']:
    shutil.copy('/fixture/'+tool,tool)
    subprocess.run(['./'+tool],check=True)
# No headers, linker or downloads. Test native code generation separately from linking.
env=dict(os.environ,LD_LIBRARY_PATH='/fixture/lib')
subprocess.run(['/fixture/cc1','-quiet','/fixture/probe.c','-o','test.s'],env=env,check=True)
subprocess.run(['/fixture/bin/rustc','--sysroot','/fixture','--emit=asm','/fixture/probe.rs','-o','rust.s'],env=env,check=True)
assert all(pathlib.Path(k).stat().st_size>0 for k in ('test.s','rust.s'))
print(pathlib.Path('/fixture/versions').read_text())
if shutil.which('cc'):
    subprocess.run(['cc','/fixture/probe.c','-o','native'],check=True)
    subprocess.run(['./native'],check=True)
pathlib.Path('pyproject.toml').write_text('[build-system]\nrequires=[]\nbuild-backend="backend"\nbackend-path=["."]\n')
pathlib.Path('backend.py').write_text("""import zipfile
def build_wheel(wheel_directory,config_settings=None,metadata_directory=None):
    n='fixture-1-py3-none-any.whl'
    with zipfile.ZipFile(wheel_directory+'/'+n,'w') as z:
        for f,t in [('WHEEL','Wheel-Version: 1.0\\nTag: py3-none-any\\n'),('METADATA','Metadata-Version: 2.1\\nName: fixture\\nVersion: 1\\n'),('RECORD','')]:
            z.writestr('fixture-1.dist-info/'+f,t)
    return n
""")
subprocess.run([sys.executable,'-m','pip','wheel','--no-index','--no-deps','--no-build-isolation','.'],check=True)
print(json.dumps(dict(cc=shutil.which('cc'),rustc=shutil.which('rustc'),pep517=True,c_asm=True,rust_asm=True)))
