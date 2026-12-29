"""Ephemeral internal-only bridge for the disconnected fixture."""
from contextlib import contextmanager
import json,uuid
from handoff_trial import docker
from request_window import require

OPTION='com.docker.network.bridge.gateway_mode_ipv4'
def observe(net,members):
    d,=json.loads(docker('network','inspect',net))
    print('bridge '+json.dumps(d),flush=True)
    require(d['Name']==net and d['Internal'] is True and not d['EnableIPv6']
            and d['Driver']=='bridge' and d['Options'][OPTION]=='isolated'
            and d['IPAM']['Config']==[dict(Subnet='172.30.0.0/24',Gateway='172.30.0.1')]
            and {k:v['IPv4Address'] for k,v in d['Containers'].items()}==
            {k:'172.30.0.%d/24'%v for k,v in members.items()},'bridge scope')

@contextmanager
def isolated():
    net='fixture26-'+uuid.uuid4().hex
    uid=docker('network','create','--internal','--driver=bridge','--subnet=172.30.0.0/24',
               '--gateway=172.30.0.1','--opt='+OPTION+'=isolated',net)
    try:
        observe(net,{})
        yield net
        observe(net,{})
    finally:
        require(docker('network','rm',uid)==uid,'bridge cleanup')
        print('removed-network '+uid,flush=True)

# Docker client proxy defaults also affect --isolated pip. Never inherit them.
EMPTY_PROXY=['--env='+k+'=' for base in ('http_proxy','https_proxy','all_proxy','ftp_proxy','no_proxy')
             for k in (base,base.upper())]

def proxy_guard(info):
    keys=[]
    for entry in info['Config']['Env']:
        key,sep,value=entry.partition('=')
        if key.lower().endswith('_proxy'):
            require(sep and not value,'injected proxy')
            keys.append(key)
    print('proxy-env '+json.dumps([info['Id'],sorted(keys)]),flush=True)
