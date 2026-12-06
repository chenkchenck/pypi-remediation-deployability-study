"""Host-side allowlist-enforcing read-only PyPI caching proxy for Layer B sandboxes.

Supports both:
1. Forward-proxy mode (`http://pypi.org/...`, `http://files.pythonhosted.org/...`)
2. Reverse-proxy / PEP 503 index mode (`PIP_INDEX_URL=http://<host>:<port>/simple/`),
   rewriting `https://files.pythonhosted.org/` links in `/simple/` responses to
   `http://<Host>/files.pythonhosted.org/` so `pip` inside the sandbox never needs
   direct HTTPS CONNECT to external hosts.

All other hosts (including private/metadata IPs) and HTTPS CONNECT tunnels are
rejected with 403 and logged to `proxy_audit.jsonl`.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import socketserver
import threading
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ALLOWED_HOSTS = {"pypi.org", "files.pythonhosted.org"}


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _make_handler(
    cache_dir: Path,
    audit_log_path: Path,
    lock: threading.Lock,
    timeout: float = 30.0,
):
    files_dir = cache_dir / "files"
    simple_dir = cache_dir / "simple"
    files_dir.mkdir(parents=True, exist_ok=True)
    simple_dir.mkdir(parents=True, exist_ok=True)

    def log_event(event: dict[str, Any]) -> None:
        event["utc"] = datetime.now(timezone.utc).isoformat()
        with lock:
            with audit_log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")

    class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            parsed = urllib.parse.urlsplit(newurl)
            if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_HOSTS:
                raise urllib.error.URLError(f"redirect target denied by allowlist: {newurl}")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(_AllowlistedRedirectHandler())

    class PyPICacheProxyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return  # Suppress noisy stderr; structured JSONL is written instead

        def do_CONNECT(self) -> None:
            log_event(
                {
                    "action": "network_denied",
                    "method": "CONNECT",
                    "url": self.path,
                    "host": self.path.split(":", 1)[0].lower(),
                    "reason": "connect_tunnel_prohibited",
                }
            )
            self.send_error(403, "CONNECT tunnels blocked by Stage 2 Layer B PyPI allowlist proxy")

        def do_GET(self) -> None:
            self._handle_request("GET")

        def do_HEAD(self) -> None:
            self._handle_request("HEAD")

        def _resolve_upstream(self) -> tuple[str, str] | None:
            """Return (host, upstream_https_url) if allowed, else None."""
            if self.path.startswith("/simple/") or self.path == "/simple":
                return "pypi.org", f"https://pypi.org{self.path}"
            if self.path.startswith("/files.pythonhosted.org/"):
                sub = self.path[len("/files.pythonhosted.org") :]
                return "files.pythonhosted.org", f"https://files.pythonhosted.org{sub}"

            parsed = urllib.parse.urlsplit(self.path)
            host = (parsed.hostname or "").lower()
            if parsed.scheme in {"http", "https"} and host in ALLOWED_HOSTS:
                upstream_url = urllib.parse.urlunsplit(("https", parsed.netloc, parsed.path, parsed.query, ""))
                return host, upstream_url
            return None

        def _rewrite_simple_links(self, body: bytes) -> bytes:
            host_hdr = self.headers.get("Host") or "127.0.0.1"
            replacement = f"http://{host_hdr}/files.pythonhosted.org/".encode("utf-8")
            return body.replace(b"https://files.pythonhosted.org/", replacement)

        def _handle_request(self, method: str) -> None:
            resolved = self._resolve_upstream()
            if resolved is None:
                parsed = urllib.parse.urlsplit(self.path)
                host = (parsed.hostname or "").lower()
                log_event(
                    {
                        "action": "network_denied",
                        "method": method,
                        "url": self.path,
                        "host": host,
                        "reason": "host_not_in_pypi_allowlist",
                    }
                )
                self.send_error(403, "Blocked by Stage 2 Layer B PyPI allowlist proxy")
                return

            host, upstream_url = resolved
            parsed_up = urllib.parse.urlsplit(upstream_url)
            accept_hdr = self.headers.get("Accept", "")
            is_json_req = host == "pypi.org" and "vnd.pypi.simple.v1+json" in accept_hdr
            key_src = f"{upstream_url}|json" if is_json_req else upstream_url
            cache_key = hashlib.sha256(key_src.encode("utf-8")).hexdigest()

            if host == "files.pythonhosted.org":
                original_filename = parsed_up.path.rsplit("/", 1)[-1] or "artifact.bin"
                # Preserve the upstream wheel/sdist basename: Layer C manifests
                # and pip --find-links require a PEP 427/standard sdist filename.
                # If two URLs collide on basename with different bytes, fail closed
                # rather than silently overwrite an artifact referenced by a manifest.
                filename = original_filename
                cached_path = files_dir / filename
                content_type = "application/octet-stream"
            else:
                cached_path = simple_dir / f"{cache_key}.cache"
                content_type = "application/vnd.pypi.simple.v1+json" if is_json_req else "text/html; charset=utf-8"

            if cached_path.exists() and method == "GET":
                sidecar = cached_path.with_name(cached_path.name + ".sha256")
                with lock:
                    try:
                        raw_data = cached_path.read_bytes()
                        sha = hashlib.sha256(raw_data).hexdigest()
                        sidecar_data = json.loads(sidecar.read_text(encoding="utf-8"))
                        expected_cache_sha = str(sidecar_data.get("sha256", ""))
                        source_urls = sidecar_data.get("source_urls", [])
                    except (OSError, ValueError, AttributeError):
                        raw_data, sha, expected_cache_sha, source_urls = b"", "", "", []
                    digest_valid = len(expected_cache_sha) == 64 and sha == expected_cache_sha
                    cache_valid = digest_valid and upstream_url in source_urls
                    # A sound artifact belonging to another URL with the same
                    # basename is retained; fetch the new URL and compare hashes.
                    if not digest_valid:
                        cached_path.unlink(missing_ok=True)
                        sidecar.unlink(missing_ok=True)
                if cache_valid:
                    log_event({"action": "cache_hit", "url": upstream_url, "filename": cached_path.name, "sha256": sha, "bytes": len(raw_data)})
                    out_data = self._rewrite_simple_links(raw_data) if host == "pypi.org" else raw_data
                    self.send_response(200)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(out_data)))
                    self.end_headers()
                    self.wfile.write(out_data)
                    return

            req_headers = {"User-Agent": "pypi-remediation-layerB-proxy/0.2.8"}
            if accept_hdr and host == "pypi.org":
                req_headers["Accept"] = accept_hdr

            req = urllib.request.Request(upstream_url, headers=req_headers, method=method)
            try:
                with opener.open(req, timeout=timeout) as resp:
                    status = getattr(resp, "status", 200)
                    ctype = resp.headers.get("Content-Type", content_type)
                    body = resp.read() if method == "GET" else b""
            except urllib.error.HTTPError as exc:
                log_event({"action": "upstream_http_error", "url": upstream_url, "status": exc.code})
                self.send_error(exc.code, str(exc.reason))
                return
            except Exception as exc:
                log_event({"action": "upstream_error", "url": upstream_url, "error": str(exc)})
                self.send_error(502, f"Upstream error: {exc}")
                return

            if method == "GET" and status == 200:
                fd, tmp_name = tempfile.mkstemp(prefix=cached_path.name + ".", suffix=".tmp", dir=cached_path.parent)
                try:
                    with os.fdopen(fd, "wb") as tmp_file:
                        tmp_file.write(body)
                        tmp_file.flush()
                        os.fsync(tmp_file.fileno())
                    os.chmod(tmp_name, 0o644)
                    sha = hashlib.sha256(body).hexdigest()
                    sidecar = cached_path.with_name(cached_path.name + ".sha256")
                    # Serialize publication of data + digest so readers never see
                    # a newly replaced file without its matching sidecar.
                    collision = False
                    with lock:
                        source_urls = [upstream_url]
                        publish_data = True
                        if cached_path.exists():
                            old_bytes = cached_path.read_bytes()
                            old_sha = hashlib.sha256(old_bytes).hexdigest()
                            try:
                                old_meta = json.loads(sidecar.read_text(encoding="utf-8"))
                                old_sources = old_meta.get("source_urls", [])
                            except (OSError, ValueError, AttributeError):
                                old_sources = []
                            collision = old_sha != sha
                            if not collision:
                                source_urls = sorted(set(old_sources) | {upstream_url})
                                publish_data = False
                        if not collision:
                            side_tmp_fd, side_tmp_name = tempfile.mkstemp(prefix=sidecar.name + ".", suffix=".tmp", dir=sidecar.parent)
                            try:
                                with os.fdopen(side_tmp_fd, "w", encoding="utf-8") as side_tmp:
                                    json.dump({"sha256": sha, "source_urls": source_urls}, side_tmp, sort_keys=True)
                                    side_tmp.flush()
                                    os.fsync(side_tmp.fileno())
                                if publish_data:
                                    Path(tmp_name).replace(cached_path)
                                Path(side_tmp_name).replace(sidecar)
                            finally:
                                Path(side_tmp_name).unlink(missing_ok=True)
                finally:
                    Path(tmp_name).unlink(missing_ok=True)
                if host == "files.pythonhosted.org" and collision:
                    log_event({"action": "cache_basename_collision", "url": upstream_url, "filename": filename, "sha256": sha})
                    self.send_error(409, "Artifact basename collision with different content; refusing cache overwrite")
                    return
                log_event(
                    {
                        "action": "fetched_and_cached",
                        "url": upstream_url,
                        "filename": cached_path.name,
                        "sha256": sha,
                        "bytes": len(body),
                    }
                )

            out_body = self._rewrite_simple_links(body) if (method == "GET" and host == "pypi.org") else body
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(out_body)))
            self.end_headers()
            if method == "GET":
                self.wfile.write(out_body)

    return PyPICacheProxyHandler


def start_layer_b_proxy(
    cache_dir: Path,
    audit_log_path: Path,
    host: str = "127.0.0.1",
    port: int = 0,
) -> tuple[_ThreadedHTTPServer, threading.Thread, int]:
    """Start the Layer B read-only PyPI allowlist proxy in a background thread."""
    audit_log_path.parent.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    handler = _make_handler(cache_dir=cache_dir, audit_log_path=audit_log_path, lock=lock)
    server = _ThreadedHTTPServer((host, port), handler)
    actual_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, actual_port


def main() -> int:
    import argparse
    import signal

    ap = argparse.ArgumentParser(description="Stage 2 Layer B PyPI allowlist proxy server")
    ap.add_argument("--cache-dir", type=Path, required=True)
    ap.add_argument("--audit-log", type=Path, required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=18080)
    args = ap.parse_args()

    srv, _th, port = start_layer_b_proxy(args.cache_dir, args.audit_log, host=args.host, port=args.port)
    print(f"layer_b_proxy listening on {args.host}:{port}", flush=True)

    def _stop(_sig, _frame):
        srv.shutdown()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        _th.join()
    except KeyboardInterrupt:
        srv.shutdown()
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
