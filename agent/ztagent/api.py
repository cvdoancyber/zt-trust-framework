"""API HTTP cục bộ (127.0.0.1) - giao diện của "điểm quyết định" cho các PEP cục bộ.

GET  /health                         trạng thái agent
GET  /trust                          Trust Score của nút, người dùng, tiến trình rủi ro nhất
GET  /authz?user=<tên|uid>&min=60    quyết định truy cập: 200 (cho phép) / 403 (từ chối)
POST /ack  {"entity","id","full","token"}   SOC xác nhận sự cố -> xóa rủi ro bền vững
"""
from __future__ import annotations

import hmac
import json
import logging
import pwd
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

log = logging.getLogger("ztagent.api")


def _resolve_uid(user: str | None):
    if user is None or user == "":
        return None
    if user.isdigit():
        return user
    try:
        return str(pwd.getpwnam(user).pw_uid)
    except KeyError:
        return None


class ApiServer:
    def __init__(self, agent, listen: str, port: int, token: str | None):
        self.agent = agent
        self.token = token
        api = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "ztagent"

            def log_message(self, fmt, *args):  # tắt log mặc định
                log.debug("api: " + fmt, *args)

            def _send(self, code: int, obj: dict):
                body = json.dumps(obj, ensure_ascii=False, default=str).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                u = urlparse(self.path)
                q = {k: v[-1] for k, v in parse_qs(u.query).items()}
                with api.agent.lock:
                    if u.path == "/health":
                        return self._send(200, api.agent.health())
                    if u.path == "/trust":
                        return self._send(200, api.agent.trust.snapshot(time.time()))
                    if u.path == "/authz":
                        try:
                            minimum = float(q.get("min", api.agent.trust.model.th_monitor))
                        except ValueError:
                            return self._send(400, {"error": "min không hợp lệ"})
                        uid = _resolve_uid(q.get("user"))
                        res = api.agent.trust.authz(uid, time.time())
                        res["allow"] = res["effective"] >= minimum
                        res["min"] = minimum
                        res["user_id"] = uid
                        res["service"] = q.get("service", "")
                        api.agent.on_authz(res)
                        return self._send(200 if res["allow"] else 403, res)
                return self._send(404, {"error": "không tìm thấy"})

            def do_POST(self):
                u = urlparse(self.path)
                n = int(self.headers.get("Content-Length", "0") or 0)
                try:
                    body = json.loads(self.rfile.read(min(n, 65536)) or b"{}")
                except ValueError:
                    return self._send(400, {"error": "JSON không hợp lệ"})
                if u.path != "/ack":
                    return self._send(404, {"error": "không tìm thấy"})
                tok = str(body.get("token", ""))
                if not api.token or not hmac.compare_digest(tok, api.token):
                    return self._send(401, {"error": "token sai"})
                entity = body.get("entity", "host")
                key = str(body.get("id") or (api.agent.hostname if entity == "host" else ""))
                with api.agent.lock:
                    ch = api.agent.acknowledge(entity, key, bool(body.get("full", False)))
                return self._send(200, {"ok": True, "change": ch})

        self.httpd = ThreadingHTTPServer((listen, int(port)), Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="ztagent-api",
                                       daemon=True)

    def start(self):
        self.thread.start()
        log.info("API lắng nghe tại %s:%s", *self.httpd.server_address[:2])

    def stop(self):
        self.httpd.shutdown()
