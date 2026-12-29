"""Trusted upstream host only. No container or artifact may select destinations."""
import ipaddress,socket
from urllib.parse import urlsplit
from request_window import require
from isolated_transfer import ROUTES
from cold_review import peer_record

HOSTS=('pypi.org','files.pythonhosted.org')


def resolve_public():
    """Call in the upstream host namespace, never in the private daemon."""
    result={}
    for host in HOSTS:
        addresses=set()
        for family,kind,proto,_,addr in socket.getaddrinfo(host,443,socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP):
            require((family,kind,proto)==(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP)
                    and addr[1]==443,'resolver contract')
            addresses.add(addr[0])
        result[host]=sorted(addresses)
    mappings(result)
    return result


def mappings(result):
    require(type(result) is dict and set(result)==set(HOSTS),'resolver inventory')
    pins=[]
    for host in HOSTS:
        addresses=result[host]
        require(type(addresses) is list and addresses and addresses==sorted(set(addresses)),'address inventory')
        for ip in addresses:
            addr=ipaddress.IPv4Address(ip)
            require(str(addr)==ip and addr.is_global and not addr.is_reserved and not addr.is_multicast
                    and not addr.is_loopback and not addr.is_link_local,'nonpublic upstream')
        pins.append(host+':'+addresses[0])
    return pins


def check_peers(result,observations):
    pins=dict(x.split(':') for x in mappings(result))
    require(len(observations)==len(ROUTES)==3,'upstream coverage')
    for (url,_),(_,_,peer,_) in zip(ROUTES,observations,strict=True):
        peer_record(peer,url)
        expected=pins[urlsplit(url).hostname]
        require(peer['addresses']==[expected] and peer['selected']==expected,'upstream peer drift')
