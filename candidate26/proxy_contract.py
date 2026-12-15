"""Host facts for the internal two-container TLS fixture only."""
import ipaddress
import json
import re
import time
from runtime26 import cmd


def check(ok, message):
    if not ok:
        raise ValueError(message)


def network_name(r):
    uid = r['execution_id']
    if 'joined_cell' in r:
        cell=r['joined_cell']
        check(r.get('isolated_tls_fixture') is True and r.get('onefile_probe') is not True
              and r.get('synthetic') is True and r.get('admission_probe') is True
              and r['stage'] in ('dependency_resolution','dependency_acquisition')
              and re.fullmatch('[0-9a-f]{32}',cell) and re.fullmatch('[0-9a-f]{32}',uid)
              and uid!=cell and r['target_id']=='synthetic-'+cell,'joined identity')
        return 'fixture26-'+cell
    check(r['synthetic'] is True and r['admission_probe'] is True and r['stage']=='dependency_acquisition'
          and r['target_id']=='synthetic-'+uid and re.fullmatch('[0-9a-f]{32}', uid), 'proxy fixture identity')
    return 'fixture26-'+uid


def member(info, name, nid, image):
    networks = info['NetworkSettings']['Networks']
    h = info['HostConfig']
    check(set(networks)=={name} and networks[name]['NetworkID']==nid and h['NetworkMode']==name
          and not h['PortBindings'] and not h['PublishAllPorts'] and not h['Links'], 'network attachment')
    check(info['Config']['Image']==image and info['Config']['User']=='65534:65534'
          and h['ReadonlyRootfs'] is True and h['Privileged'] is False and h['IpcMode']=='none'
          and h['CapDrop']==['ALL'] and not h['CapAdd'] and 'no-new-privileges' in h['SecurityOpt']
          and info['State']['Running'] is True, 'member confinement')
    addr = networks[name]['IPAddress']
    check(ipaddress.IPv4Address(addr).is_private and not networks[name].get('GlobalIPv6Address'), 'internal address')
    return dict(id=info['Id'],address=addr,network_id=nid,image_id=info['Image'],image=info['Config']['Image'],
                user=info['Config']['User'],host={k:h[k] for k in ('NetworkMode','PortBindings','PublishAllPorts',
                'Links','ReadonlyRootfs','Privileged','IpcMode','CapDrop','CapAdd','SecurityOpt','Dns','ExtraHosts')})


def snapshot(r, root, net, proxy, target=None):
    name=network_name(r)
    nid=r['network_id']
    check(net['Id']==nid and net['Name']==name and net['Internal'] is True and net['Driver']=='bridge'
          and not net['EnableIPv6'] and net['Scope']=='local', 'network boundary')
    expected={r['proxy_id']}
    if target is not None:
        expected.add(r['container'])
    check(set(net['Containers'])==expected and r['proxy_id']==proxy['Id'], 'network membership')
    peer=member(proxy,name,nid,r['image'])
    routes=['files.pythonhosted.org:127.0.0.1']
    if 'joined_cell' in r:
        routes.append('pypi.org:127.0.0.1')
    check(peer['address']==r['proxy_ip'] and sorted(peer['host']['ExtraHosts'])==routes,
          'TLS fixture route')
    mounts=proxy['Mounts']
    rw={'/cache/files':str(root/'proxy/files'),'/cache/simple':str(root/'proxy/simple'),'/audit':str(root/'audit')}
    check(len(mounts)==7 and {m['Destination'] for m in mounts}==set(rw)|{'/src','/cache','/origin','/origin.py'}
          and all(m['Type']=='bind' and m['Propagation']=='rprivate' for m in mounts)
          and {m['Destination']:m['Source'] for m in mounts if m['RW']}==rw, 'proxy mounts')
    result=dict(name=name,network_id=nid,driver=net['Driver'],internal=net['Internal'],ipv6=net['EnableIPv6'],
                scope=net['Scope'],proxy=peer,mounts=mounts,members=net['Containers'])
    if target is not None:
        client=member(target,name,nid,r['image'])
        check(client['id']==r['container'] and client['id']!=peer['id'] and client['address']!=peer['address']
              and client['image_id']==peer['image_id'] and client['host']['Dns']==['127.0.0.1']
              and not client['host']['ExtraHosts'], 'client identity')
        result['target']=client
    for m in [peer]+([client] if target is not None else []):
        check(net['Containers'][m['id']]['IPv4Address'].split('/')[0]==m['address'], 'address binding')
    return result


def inspect(r,root,target=None):
    net,=json.loads(cmd('docker','network','inspect',r['network_id']))
    proxy,=json.loads(cmd('docker','inspect',r['proxy_id']))
    return snapshot(r,root,net,proxy,target)


def ready(proxy):
    # No HTTP request or externally visible connection before the audited sequence.
    probe="""import time
deadline=time.monotonic()+10
while time.monotonic()<deadline:
    with open('/proc/net/tcp') as f:
        if any(row.split()[1].endswith(':46A0') and row.split()[3]=='0A' for row in list(f)[1:]):
            break
    time.sleep(.05)
else: raise SystemExit('listener unavailable')
"""
    cmd('docker','exec','--user=65534:65534',proxy,'python','-I','-S','-B','-c',probe)


def sidecar(proxy):
    """Read only the trusted fixture sidecar as its original non-root owner."""
    program="""import os,stat,base64
fd=os.open('/cache/files/fixture-1-py3-none-any.whl.sha256',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,'rb') as stream:
    info=os.fstat(fd)
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.getuid()==65534
            and 0<info.st_size<=4096):
        raise ValueError('fixture sidecar')
    data=stream.read(4097)
    if len(data)!=info.st_size:raise ValueError('sidecar changed')
    print(base64.b64encode(data).decode('ascii'))
"""
    return cmd('docker','exec','--user=65534:65534',proxy,'python','-I','-S','-B','-c',program)
