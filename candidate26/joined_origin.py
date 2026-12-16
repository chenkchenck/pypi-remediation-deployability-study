"""Two trusted fixture wheels and PEP 691 projects, loopback only."""
import hashlib,http.server,json,ssl,threading,sys
from pathlib import Path

resources={}
for name in ('bridge','fixture'):
    wheel=Path('/origin/'+name+'-1-py3-none-any.whl')
    payload=wheel.read_bytes()
    index=json.dumps({'meta':{'api-version':'1.0'},'name':name,'files':[{
        'filename':wheel.name,'url':'https://files.pythonhosted.org/'+wheel.name,
        'hashes':{'sha256':hashlib.sha256(payload).hexdigest()}}]},sort_keys=True).encode()
    resources['pypi.org','/simple/'+name+'/']=index,'application/vnd.pypi.simple.v1+json'
    resources['files.pythonhosted.org','/'+wheel.name]=payload,'application/octet-stream'


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        key=self.headers['Host'],self.path
        if key not in resources:
            self.send_error(404)
            return
        body,kind=resources[key]
        self.send_response(200)
        self.send_header('Content-Type',kind)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)


srv=http.server.HTTPServer(('127.0.0.1',443),Origin)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/origin/cert','/origin/key')
srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
threading.Thread(target=srv.serve_forever,daemon=True).start()
sys.path.insert(0,'/src')
from stage2_framework.layer_b_proxy import main
sys.exit(main())
