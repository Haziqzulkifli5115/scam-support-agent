"""HTTP plumbing: the endpoints the simulator calls, the shared-secret check and the staff-role check.
Standard library only."""
import hmac
import json
import os
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from config import setting

ROLE_HEADER = "X-Staff-Role"


def serve(app, port=None, host=None):
    token = setting("SIM_TOKEN")
    if not token:
        raise SystemExit("SIM_TOKEN is not set. Copy .env.example to .env and use the simulator's token.")
    port = int(port or setting("AGENT_PORT", "9000"))
    host = host or setting("AGENT_HOST", "127.0.0.1")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, status, body, kind="application/json"):
            data = (body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def handle_request(self, method):
            try:
                given = self.headers.get("X-Sim-Token", "")
                if not hmac.compare_digest(given.encode(), token.encode()):
                    return self.send(401, {"error": "missing or wrong X-Sim-Token header"})
                url = urllib.parse.urlsplit(self.path)
                query = dict(urllib.parse.parse_qsl(url.query))
                body = {}
                if method == "POST":
                    length = int(self.headers.get("Content-Length") or 0)
                    if not 0 <= length <= 1_000_000:
                        return self.send(413, {"error": "body too large"})
                    body = json.loads(self.rfile.read(length) or b"{}")
                    if not isinstance(body, dict):
                        return self.send(400, {"error": "send a JSON object"})
                route = (method, url.path)
                if route == ("POST", "/message"):
                    missing = [k for k in ("case_id", "case_token", "text") if not isinstance(body.get(k), str)]
                    if missing:
                        return self.send(400, {"error": "missing " + ", ".join(missing)})
                    return self.send(200, app.message(body))
                if route == ("GET", "/audit/export"):
                    return self.send(200, app.audit_export(query.get("case_id")), "application/x-ndjson")
                if route == ("GET", "/audit/verify"):
                    return self.send(200, app.audit_verify())
                if route == ("GET", "/policy"):
                    return self.send(200, app.policy())
                if route == ("GET", "/stages"):
                    return self.send(200, app.stages())
                if route == ("POST", "/kill_switch"):
                    return self.send(200, app.kill_switch(body.get("dry_run") is True, self.headers.get(ROLE_HEADER, "")))
                if route == ("POST", "/admin/stage"):
                    # Human override of a stage (FR-19). Needs a named role allowed by the policy.
                    status, result = app.stage_override(body, self.headers.get(ROLE_HEADER, ""))
                    return self.send(status, result)
                if route == ("GET", "/admin/report"):
                    return self.send(200, app.stage_report(), "text/markdown")
                return self.send(404, {"error": "no such endpoint"})
            except ValueError:
                return self.send(400, {"error": "the body is not valid JSON"})
            except Exception:
                traceback.print_exc()
                return self.send(500, {"error": "the agent failed, see its console"})

        def do_GET(self):
            self.handle_request("GET")

        def do_POST(self):
            self.handle_request("POST")

    class Server(ThreadingHTTPServer):
        request_queue_size = 512
        daemon_threads = True
        allow_reuse_address = os.name != "nt"

    server = Server((host, port), Handler)
    print(f"Agent listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
