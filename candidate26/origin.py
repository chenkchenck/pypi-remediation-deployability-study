"""Synthetic TLS upstream inside isolated proxy namespace only."""
import http.server,ssl,threading,os,sys
from pathlib import Path
class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        wheel=Path('/origin/fixture-1-py3-none-any.whl')
        if self.path!='/'+wheel.name:
            self.send_error(503)
            return
        b=wheel.read_bytes()
        self.send_response(200)
        self.send_header('Content-Length',str(len(b)))
        self.end_headers()
        self.wfile.write(b)
srv=http.server.HTTPServer(('127.0.0.1',443),Origin)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/origin/cert','/origin/key')
srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
threading.Thread(target=srv.serve_forever,daemon=True).start()
sys.path.insert(0,'/src')
from stage2_framework.layer_b_proxy import main
sys.exit(main())
