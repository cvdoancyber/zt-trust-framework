"""Kiểm thử API cục bộ (PDP cho các PEP: PAM, reverse proxy...)."""
import json
import time
import urllib.error
import urllib.request

from ztagent.agent import Agent
from ztagent.api import ApiServer
from ztagent.rules import Indicator


def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def _post(url, data):
    req = urllib.request.Request(url, data=json.dumps(data).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_api_authz_and_ack(cfg):
    a = Agent(cfg, live=False)
    a.start()
    api = ApiServer(a, "127.0.0.1", 0, "secret-token")
    api.start()
    base = "http://127.0.0.1:%d" % api.httpd.server_address[1]
    try:
        code, body = _get(base + "/health")
        assert code == 200 and body["status"] == "ok"
        code, body = _get(base + "/authz?user=0&min=60")
        assert code == 200 and body["allow"] is True
        # sự kiện nghiêm trọng, bền vững -> nút xuống RESTRICT (T ~ 54.9)
        ev = {"type": "exec", "ts": time.time(), "pid": 4242, "uid": 0, "euid": 0, "auid": 0,
              "name": "x", "tags": set(), "lineage": ["x"], "lineage_pids": [4242],
              "lineage_keys": ["4242:0"]}
        a.trust.apply(ev, [Indicator("C", "crit", 1.0, persistent=True)])
        code, body = _get(base + "/authz?user=0&min=60&service=sudo")
        assert code == 403 and body["allow"] is False and body["effective"] < 60
        code, body = _post(base + "/ack", {"entity": "host", "token": "sai"})
        assert code == 401
        code, body = _post(base + "/ack", {"entity": "host", "full": True, "token": "secret-token"})
        assert code == 200 and body["change"]["level"] == "ALLOW"
        code, body = _get(base + "/trust")
        assert code == 200 and body["host"]["level"] == "ALLOW"
    finally:
        api.stop()
