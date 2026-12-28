"""Reproducible, constant-only input for synthetic Layer B engineering checks."""
from base64 import urlsafe_b64encode
from hashlib import sha256
from io import BytesIO
from zipfile import ZipFile,ZipInfo

NAME='consumer-1-py3-none-any.whl'


def build():
    prefix='consumer-1.dist-info/'
    files={
        "consumer.py":b"VALUE = 1\n",
        prefix+'METADATA':b'Metadata-Version: 2.1\nName: consumer\nVersion: 1\nRequires-Dist: packaging==24.2\n\n',
        prefix+'WHEEL':b'Wheel-Version: 1.0\nGenerator: stage2-control\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
    }
    record=[]
    for name,body in files.items():
        value=urlsafe_b64encode(sha256(body).digest()).rstrip(b'=').decode()
        record.append(f'{name},sha256={value},{len(body)}\n')
    files[prefix+'RECORD']=(''.join(record)+prefix+'RECORD,,\n').encode()
    buf=BytesIO()
    with ZipFile(buf,'w') as z:
        for name,body in files.items():
            info=ZipInfo(name,(1980,1,1,0,0,0))
            info.create_system=3
            info.external_attr=0o100644<<16
            z.writestr(info,body)
    return buf.getvalue()


def identity():
    return dict(canonical_name='consumer',canonical_version='1',
                artifact_filename=NAME,artifact_sha256=sha256(build()).hexdigest())


def verify_input(root):
    import stat
    folder=root/'inputs'
    path=folder/NAME
    if folder.resolve(strict=True)!=folder or list(folder.iterdir())!=[path]:
        raise ValueError('cold input inventory')
    info=path.lstat()
    expected=build()
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size==len(expected)
            and stat.S_IMODE(info.st_mode)==0o444 and path.read_bytes()==expected):
        raise ValueError('cold input identity')
    return folder


def prepare_input(root):
    path=root/'inputs'/NAME
    with path.open('xb') as stream:
        stream.write(build())
    path.chmod(0o444)
    verify_input(root)
