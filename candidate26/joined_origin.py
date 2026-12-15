"""One trusted, dependency-free fixture wheel and one PEP 691 project, loopback only."""
import hashlib,http.server,json,ssl,threading,sys
from pathlib import Path

wheel=Path('/origin/fixture-1-py3-none-any.whl')
payload=wheel.read_bytes()
index=json.dumps({'meta':{'api-version':'1.0'},'name':'fixture','files':[{
    'filename':wheel.name,'url':'https://files.pythonhosted.org/'+wheel.name,
    'hashes':{'sha256':hashlib.sha256(payload).hexdigest()}}]},sort_keys=True).encode()


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path=='/simple/fixture/' and self.headers['Host']=='pypi.org':
            body,kind=index,'application/vnd.pypi.simple.v1+json'
        elif self.path=='/'+wheel.name and self.headers['Host']=='files.pythonhosted.org':
            body,kind=payload,'application/octet-stream'
        else:
            self.send_error(404)
            return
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
