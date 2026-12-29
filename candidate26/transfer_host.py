"""Host-controlled two-stage windows for a synthetic cold cell, never production."""
from contextlib import contextmanager
from datetime import datetime,timezone
import os
from cold_sidecar import manifest
from cold_control import transfer_phase
from isolated_transfer import once,read
from request_window import canonical,require,snapshot
from transfer_mounts import layout


class Windows:
    def __init__(self,root,doc):
        self.root=root
        self.paths=layout(root)
        self.control=self.paths[2]
        self.identity=self.identities()
        self.raw=canonical(manifest(doc['cell'],doc['bindings']))
        require(self.raw==canonical(doc) and all(not any(d.iterdir()) for d in self.paths),'fresh control')
        self.control.chmod(0o755)
        once(self.control,'control.json',self.raw,host_readonly=True)
        self.index=0
        self.history=[]

    def identities(self):
        return [(s.st_dev,s.st_ino) for s in (p.stat() for p in layout(self.root))]

    def verify(self,doc):
        require(self.identity==self.identities() and self.raw==canonical(doc)
                and self.raw==read(self.control,'control.json',4096),'control identity')

    @contextmanager
    def phase(self,doc,identity):
        i=self.index
        self.verify(doc)
        require(i in (0,1) and identity==doc['bindings'][i],'phase order')
        self.index=-1
        ctx=dict(identity,active=True,window_start_utc=datetime.now(timezone.utc).isoformat())
        file=self.control/'context'
        once(self.control,'context',canonical(ctx),host_readonly=True)
        try:
            original=snapshot(file)
            yield ctx.copy()
            self.verify(doc)
            require(snapshot(file)==original and original[0]==ctx,'context replaced')
        finally:
            file.unlink()
            fd=os.open(self.control,os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
        q,p,_=self.paths
        expected={str(j) for j in range(3) if transfer_phase(identity['python_version'],j)<=i}
        require({f.name for f in q.iterdir()}==expected and
                all(read(p,j+'.done',4096) for j in expected),'phase coverage')
        self.history.append(canonical(ctx))
        self.index=i+1

    def finish(self,doc,observations):
        from isolated_transfer import check_complete
        self.verify(doc)
        require(self.index==2 and not os.path.lexists(self.control/'context'),'unfinished phases')
        for j,obj in enumerate(observations):
            require(canonical(obj[0])==self.history[transfer_phase(doc['bindings'][0]['python_version'],j)],
                    'host window')
        return check_complete(*self.paths[:2],doc,observations)
