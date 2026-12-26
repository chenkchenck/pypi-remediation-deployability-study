"""Engineering control. Caller supplies isolated proxy transport, never install."""
import re
from onefile import pinned,checked_body,check_type
from index_evidence import digest,select,require,_embedded_metadata

INDEX='https://pypi.org/simple/packaging/'
MEDIA='application/vnd.pypi.simple.v1+json'


def collect(get,save,*,index_limit):
    """get returns a context-managed response. save durably records each raw body.
    No default network implementation, credentials or production authority.
    """
    require(type(index_limit) is int and index_limit>0,'index limit')
    with get(INDEX,MEDIA) as response:
        header=response.headers.get_all
        require(response.status==200 and not header('Location'),'index redirect or status')
        require(header('Content-Type')==[MEDIA] and not header('Transfer-Encoding')
                and not header('Content-Encoding'),'index headers')
        lengths=header('Content-Length') or []
        require(len(lengths)==1 and re.fullmatch('[1-9][0-9]{0,18}',lengths[0])
                and int(lengths[0])<=index_limit,'index length')
        size=int(lengths[0])
        index=response.read(size+1)
        require(len(index)==size,'index truncated')
    pin=save(INDEX,index)
    require(pin==digest(index),'index readback')
    plan=[]
    for metadata in (True,False):
        url,size,sha=pinned(metadata)
        entry=select(INDEX,index,pin,url)
        require(entry['sha256']==sha and entry['artifact_sha256']==pinned(False)[2]
                and entry['size'] in (None,size),'control pin')
        plan.append(entry)
    bodies=[]
    for entry in plan:
        url=entry['url']
        with get(url,'application/octet-stream') as response:
            check_type(response.headers,entry)
            body=checked_body(response,metadata=entry['metadata'])
        require(save(url,body)==entry['sha256'],'artifact readback')
        bodies.append(body)
    _embedded_metadata(bodies[1],plan[1]['filename'],bodies[0])
    return dict(index_sha256=pin,objects=plan,synthetic=True,production_eligible=False)
