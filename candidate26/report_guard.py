"""Capture pip output from a dedicated volume, without trusting pip to authorize a run."""
import base64
import hashlib
import json
import os
import stat
from pathlib import Path
from urllib.parse import unquote

LIMIT=2**24
NAME='pip_report.json'


def check(ok,message):
    if not ok:
        raise ValueError(message)


def unique(items):
    obj=dict(items)
    check(len(items)==len(obj),'duplicate key')
    return obj


def decode(raw,target,version):
    doc=json.loads(raw.decode('utf-8'),object_pairs_hook=unique)
    json.dumps(doc,allow_nan=False)
    check(type(doc) is dict and doc.get('version')=='1' and
          type(doc.get('pip_version')) is str and doc['pip_version'],'report format')
    env=doc.get('environment')
    check(type(env) is dict and env.get('python_version')==version and
          env.get('implementation_name')=='cpython' and env.get('platform_machine')=='x86_64'
          and env.get('platform_system')=='Linux','report platform')
    entries=doc.get('install')
    check(type(entries) is list and entries,'empty install')
    requested=[]
    for entry in entries:
        check(type(entry) is dict and type(entry.get('requested')) is bool,'requested')
        if entry['requested']:
            requested.append(entry)
    check(len(requested)==1,'requested count')
    item=requested[0]
    meta=item['metadata']
    check(item['is_direct'] is True and meta['name']==target['canonical_name']
          and meta['version']==target['canonical_version'],'requested identity')
    dl=item['download_info']
    name=target['artifact_filename']
    check(name and name==Path(name).name and name not in ('.','..') and
          unquote(dl['url'],errors='strict')=='file:///mnt/cache/'+name,'artifact path')
    archive=dl['archive_info']
    expected=target['artifact_sha256']
    check(archive['hashes']['sha256']==expected and
          ('hash' not in archive or archive['hash']=='sha256='+expected),'artifact digest')
    return doc


def before(directory,record):
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        check(not os.listdir(fd),'stale report directory')
        info=os.fstat(fd)
        record['report_directory']=[info.st_dev,info.st_ino]
    finally:
        os.close(fd)


def collect(directory,record,target,version):
    try:
        parent=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            info=os.fstat(parent)
            check(record['report_directory']==[info.st_dev,info.st_ino],'directory identity')
            check(os.listdir(parent)==[NAME],'report inventory')
            fd=os.open(NAME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
            with os.fdopen(fd,'rb') as stream:
                info=os.fstat(fd)
                check(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and 0<info.st_size<LIMIT,'report type')
                raw=stream.read(LIMIT)
                check(len(raw)==info.st_size,'report changed')
        finally:
            os.close(parent)
        record.update(report_b64=base64.b64encode(raw).decode('ascii'),
                      report_sha256=hashlib.sha256(raw).hexdigest())
        record['report']=decode(raw,target,version)
        return raw
    except Exception:
        record['measurement_tool_error']=True
        raise
