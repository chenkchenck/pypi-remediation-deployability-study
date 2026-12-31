"""Synthetic only. Dedicated inherited Unix socketpair, never a listener or command port.
Owner must create the pair before isolation and close each unused end before exec.
The isolated supervisor keeps its endpoint private, never mounted into either container.
"""
import json,os,secrets,socket
import cold_destinations,cold_policy
from request_window import canonical,require,unique

ORDER=('resolve','before','prestart','running','after')
LIMIT=70000

def namespace(who):
    return os.readlink('/proc/'+who+'/ns/net')

def check(sock):
    require(sock.family==socket.AF_UNIX and sock.type==socket.SOCK_SEQPACKET
            and not sock.getsockname() and not sock.getpeername(),'private reader channel')
    sock.set_inheritable(False)

def serve(sock):
    """In a separate, independently managed host reader process. No arbitrary arguments."""
    with sock:
        check(sock)
        host=namespace('1')
        import time
        from cell_window import READER
        # Start before the four offline stages. All five receives share
        # one finite limit. Individual RPC and policy timeouts stay fixed.
        stop=time.monotonic()+READER
        for index,op in enumerate(ORDER):
            left=stop-time.monotonic()
            require(left>0,'host observation expired')
            sock.settimeout(left)
            query=sock.recv(34)
            require(len(query)==33 and namespace('self')==host,'reader request')
            # If startup aborted, only the final cleanup observation may skip phases.
            require(query[0]==index or (index in (2,3) and query[0]==4),'reader phase')
            if index==0:
                addresses=cold_destinations.resolve_public()
                cold_destinations.mappings(addresses)
                value=addresses
            else:
                value=cold_policy.read_policy()
                cold_policy.validate(value,addresses,host)
            packet=query+canonical(value)
            require(namespace('self')==host and len(packet)<=LIMIT,'reader response')
            require(sock.send(packet)==len(packet),'reader write')
            if query[0]==4:return

class Upstream:
    """The preapproved daemon adapter is separate and never serialized over this channel."""
    def __init__(self,sock,daemon):
        check(sock)
        require(callable(daemon),'missing independent daemon')
        self.sock,self.daemon=sock,daemon
        self.host=namespace('1')
        self.private=namespace('self')
        require(self.private!=self.host,'reader isolation')
        self.index=0
        sock.settimeout(8)

    def __call__(self,*args,**kwargs):
        return self.daemon(*args,**kwargs)

    def _read(self,phase):
        try:
            cleanup=phase=='after' and self.index in (2,3)
            require(cleanup or (0<=self.index<len(ORDER) and ORDER[self.index]==phase),'reader order')
            require(namespace('self')==self.private and namespace('1')==self.host,'reader namespace')
            tag=bytes([ORDER.index(phase)])+secrets.token_bytes(32)
            require(self.sock.send(tag)==len(tag),'reader send')
            raw=self.sock.recv(LIMIT+1)
            require(len(raw)<=LIMIT and raw.startswith(tag),'reader binding')
            value=json.loads(raw[len(tag):],object_pairs_hook=unique)
            require(raw==tag+canonical(value),'reader encoding')
            if phase=='resolve':
                cold_destinations.mappings(value)
                self.addresses=canonical(value)
            else:
                cold_policy.validate(value,json.loads(self.addresses),self.host)
            self.index=-1 if cleanup else self.index+1
            return value
        except BaseException:
            self.sock.close()
            raise

    def resolve_public(self):return self._read('resolve')
    def read_policy(self,phase):
        require(phase in ORDER[1:],'policy phase')
        return self._read(phase)


def supervise(sock,daemon,blobs):
    """For a trusted launcher inside the already isolated synthetic namespace only."""
    import trial
    with sock:
        upstream=Upstream(sock,daemon)
        trial.supervise_cold(upstream,blobs)
        require(upstream.index==len(ORDER),'incomplete reader evidence')
