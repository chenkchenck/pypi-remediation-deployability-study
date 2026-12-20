"""Check Docker-created environment before any joined payload starts."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import time

from runtime26 import cmd

NAMES={'PATH','LANG','GPG_KEY','PYTHON_VERSION','PYTHON_SHA256','PYTHON_PIP_VERSION',
       'PYTHON_GET_PIP_URL','PYTHON_GET_PIP_SHA256','PYTHON_SETUPTOOLS_VERSION'}
IMAGES=json.loads((Path(__file__).resolve().parents[1]/'audit25/images.json').read_bytes())


def require(ok,reason):
    if not ok:
        raise ValueError(reason)


def online(ip):
    addr=ipaddress.IPv4Address(ip)
    require(str(addr)==ip and addr.is_private and not (addr.is_loopback or addr.is_link_local
            or addr.is_reserved or addr.is_unspecified),'internal proxy')
    url='http://'+ip+':18080'
    return dict(PIP_INDEX_URL=url+'/simple/',PIP_TRUSTED_HOST=ip,HTTP_PROXY=url,
                HTTPS_PROXY=url,NO_PROXY=ip+',127.0.0.1,localhost')


def proxy_options(opts,ip):
    expected=online(ip)
    selected=[x for x in opts if x.startswith('--env=') and x.split('=',2)[1].upper() in expected]
    require(sorted(selected)==sorted('--env='+k+'='+v for k,v in expected.items()),'proxy environment')
    return selected


def mapping(entries):
    result={}
    for item in entries:
        k,sep,v=item.partition('=')
        require(sep and k and k not in result,'invalid environment')
        result[k]=v
    return result


def digest(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def validate(info,ref,row,cid,*,proxy=False):
    image=row['image']
    version=row['python_version']
    require(IMAGES[version]==image==info['Config']['Image'] and info['Id']==cid
            and re.fullmatch('[a-f0-9]{64}',cid) and info['Image']==ref['Id']
            and re.fullmatch('sha256:[a-f0-9]{64}',ref['Id']) and
            (ref['Os'],ref['Architecture'])==('linux','amd64') and
            info['State']['Status']=='created' and info['State']['Running'] is False,'created identity')
    base=mapping(ref['Config']['Env'])
    require(set(base)<=NAMES and 'PATH' in base and
            base['PYTHON_VERSION'].startswith(version+'.'),'image environment')
    if proxy:
        role='proxy'
        extra=dict(SSL_CERT_FILE='/origin/cert')
    else:
        role='online' if row['stage'] in ('dependency_resolution','dependency_acquisition') else 'offline'
        extra=dict(HOME='/tmp',TMPDIR='/tmp',PIP_DISABLE_PIP_VERSION_CHECK='1')
        extra.update(online(row['proxy_ip']) if role=='online' else
                     dict(PIP_NO_INDEX='1',PIP_FIND_LINKS='/mnt/offline_cache'))
    actual=mapping(info['Config']['Env'])
    require(actual==base|extra,'container environment')
    # Only frozen-image defaults and predeclared, checked overrides may be recorded.
    return dict(container=cid,image=image,image_id=ref['Id'],role=role,
                defaults=base,overrides=extra,environment_sha256=digest(actual),at=time.monotonic())


def inspect_created(info,row,cid,*,proxy=False):
    ref,=json.loads(cmd('docker','image','inspect',row['image']))
    return validate(info,ref,row,cid,proxy=proxy)
