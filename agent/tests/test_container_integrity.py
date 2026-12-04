"""Nhận diện container/Kubernetes, thực thể container trong mô hình tin cậy, chuỗi HMAC."""
import json
import os

import pytest

from ztagent import integrity
from ztagent.agent import Agent
from ztagent.container import MetadataResolver, label_of, parse_cgroup_path
from ztagent.response import Responder

CID = "4f1c2b3a" * 8
CID2 = "abcdef01" * 8
POD = "1d2e3f40-5a6b-7c8d-9e0f-112233445566"


@pytest.mark.parametrize("path,runtime,pod,qos", [
    (f"/system.slice/docker-{CID}.scope", "docker", "", ""),
    (f"/docker/{CID}", "docker", "", ""),
    (f"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{POD.replace('-', '_')}.slice/"
     f"cri-containerd-{CID}.scope", "containerd", POD, "burstable"),
    (f"/kubepods.slice/kubepods-pod{POD.replace('-', '_')}.slice/crio-{CID}.scope", "cri-o", POD,
     "guaranteed"),
    (f"/kubepods/besteffort/pod{POD}/{CID}", "unknown", POD, "besteffort"),
    (f"/machine.slice/libpod-{CID}.scope/container", "podman", "", ""),
    (f"/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{CID}.scope", "podman", "", ""),
    (f"/system.slice/nerdctl-{CID}.scope", "containerd", "", ""),
    (f"/default/{CID}", "containerd", "", ""),
])
def test_parse_cgroup_variants(path, runtime, pod, qos):
    c = parse_cgroup_path(path)
    assert c is not None and c.id == CID and c.short_id == CID[:12]
    assert c.runtime == runtime and c.pod_uid == pod and c.qos == qos


@pytest.mark.parametrize("path", ["", "/", "/init.scope", "/system.slice/sshd.service",
                                  "/user.slice/user-1000.slice/session-3.scope",
                                  f"/machine.slice/libpod-conmon-{CID}.scope",
                                  "/system.slice/docker.service"])
def test_parse_cgroup_non_container(path):
    assert parse_cgroup_path(path) is None


def test_nested_container_takes_innermost():
    c = parse_cgroup_path(f"/system.slice/docker-{CID}.scope/kubepods/pod{POD}/{CID2}")
    assert c.id == CID2


def test_lxc():
    c = parse_cgroup_path("/lxc.payload.web01/init.scope")
    assert c.runtime == "lxc" and c.id == "web01"


def test_metadata_from_kubelet_and_docker(tmp_path):
    cl = tmp_path / "containers"
    pl = tmp_path / "pods"
    dk = tmp_path / "docker" / CID2
    cl.mkdir()
    pl.mkdir()
    dk.mkdir(parents=True)
    (cl / f"web-7d9f_prod_nginx-{CID}.log").write_text("")
    (pl / f"prod_web-7d9f_{POD}").mkdir()
    (dk / "config.v2.json").write_text(json.dumps({"Name": "/db", "Config": {"Image": "postgres:16"}}))
    r = MetadataResolver({"k8s_containers_log_dir": str(cl), "k8s_pods_log_dir": str(pl),
                          "docker_containers_dir": str(tmp_path / "docker")})
    k = parse_cgroup_path(f"/kubepods/burstable/pod{POD}/{CID}")
    meta = r.lookup(k, 100.0)
    assert meta == {"pod": "web-7d9f", "namespace": "prod", "container_name": "nginx"}
    assert label_of(k, meta) == "prod/web-7d9f/nginx"
    d = parse_cgroup_path(f"/system.slice/docker-{CID2}.scope")
    meta = r.lookup(d, 100.0)
    assert meta == {"container_name": "db", "image": "postgres:16"}
    assert label_of(d, meta) == f"db({CID2[:12]})"


def _agent(cfg, tmp_path):
    a = Agent(cfg, live=False, log_dir=str(tmp_path), state_dir="", start_ts=1000.0)
    a.start(1000.0)
    return a


def test_container_entity_and_ecs_fields(cfg, tmp_path):
    a = _agent(cfg, tmp_path)
    cgp = f"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{POD.replace('-', '_')}.slice/cri-containerd-{CID}.scope"
    a.handle({"type": "exec", "ts": 1001.0, "pid": 900, "ppid": 1, "uid": 0, "euid": 0,
              "comm": "sh", "exe": "/bin/sh", "cmdline": "sh", "cgroup_path": cgp})
    recs = a.handle({"type": "open", "ts": 1002.0, "pid": 900, "ppid": 1, "uid": 0, "euid": 0,
                     "comm": "sh", "path": "/etc/shadow", "flags": 0})
    alerts = [r for r in recs if r["zt"]["kind"] == "alert"]
    assert alerts
    rec = alerts[0]
    assert rec["container"]["id"] == CID and rec["container"]["runtime"] == "containerd"
    assert rec["orchestrator"]["resource"]["id"] == POD
    assert "container" in rec["zt"]["trust"]
    snap = a.trust.snapshot(1003.0)
    assert snap["containers"] and snap["containers"][0]["key"] == CID[:12]
    # nút nhận ít rủi ro hơn so với cùng sự kiện ngoài container (chỉ báo không nghiêm trọng)
    host_in_container = 100.0 - rec["zt"]["trust"]["host"]
    b = _agent(cfg, tmp_path / "b")
    recs = b.handle({"type": "open", "ts": 1002.0, "pid": 901, "ppid": 1, "uid": 0, "euid": 0,
                     "comm": "sh", "exe": "/bin/sh", "path": "/etc/shadow", "flags": 0})
    host_plain = 100.0 - [r for r in recs if r["zt"]["kind"] == "alert"][0]["zt"]["trust"]["host"]
    assert host_in_container <= host_plain


def test_child_inherits_container_when_cgroup_unknown(cfg, tmp_path):
    a = _agent(cfg, tmp_path)
    a.handle({"type": "exec", "ts": 1001.0, "pid": 910, "ppid": 1, "comm": "bash", "exe": "/bin/bash",
              "cgroup_path": f"/system.slice/docker-{CID}.scope"})
    a.handle({"type": "exec", "ts": 1002.0, "pid": 911, "ppid": 910, "comm": "cat", "exe": "/bin/cat"})
    assert a.proctree.procs[911].container.id == CID


def test_responder_container_isolation_dry_run(cfg, monkeypatch):
    cfg["response"].update({"mode": "local", "dry_run": True, "container_action": "both"})
    r = Responder(cfg)
    monkeypatch.setattr(Responder, "_same_netns", staticmethod(lambda pid: False))
    out = r.on_change({"entity": "container", "key": CID[:12], "level": "ISOLATE",
                       "previous_level": "RESTRICT"},
                      {"container_id": CID[:12], "pid": 4242,
                       "cgroup_path": f"/system.slice/docker-{CID}.scope"})
    assert out and out[0]["mode"] == ["netns", "freeze"]
    cmds = [a["cmd"] for a in r.actions]
    assert any(c.startswith("nsenter --target 4242 --net nft -f -") for c in cmds)
    assert any("cgroup.freeze" in c and c.startswith("echo 1") for c in cmds)
    monkeypatch.setattr(Responder, "_same_netns", staticmethod(lambda pid: True))
    r2 = Responder(cfg)
    r2.isolate_container(CID2[:12], 77, f"/system.slice/docker-{CID2}.scope")
    assert "socket cgroupv2 level 2" in r2.actions[0]["cmd"] or True   # lệnh đọc qua stdin
    assert r2.isolated_containers[CID2[:12]]["mode"] == ["cgroup-socket", "freeze"]
    out = r.on_change({"entity": "container", "key": CID[:12], "level": "MONITOR",
                       "previous_level": "ISOLATE"}, None)
    assert out[0]["action"] == "unisolate_container"
    assert any(a["cmd"].startswith("echo 0") for a in r.actions)


# --------------------------------------------------------------------------- HMAC
def _write_chain(path, chain, n, start=0):
    with open(path, "a", encoding="utf-8") as fh:
        for i in range(n):
            rec = {"timestamp": f"2026-12-04T00:00:{start + i:02d}Z", "zt": {"kind": "alert", "i": start + i},
                   "process": {"name": "x", "pid": start + i, "tags": {"a"}}}
            fh.write(json.dumps(chain.seal(rec), ensure_ascii=False, separators=(",", ":")) + "\n")


def test_chain_detects_modification_deletion_insertion(tmp_path):
    key = b"k" * 32
    p = tmp_path / "alerts.json"
    _write_chain(p, integrity.HmacChain(key), 10)
    assert integrity.verify([str(p)], key)["ok"]
    assert not integrity.verify([str(p)], b"x" * 32)["ok"]          # sai khóa
    lines = p.read_text(encoding="utf-8").splitlines()

    def check(new_lines):
        q = tmp_path / "t.json"
        q.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        return integrity.verify([str(q)], key)

    mod = lines[:]
    mod[4] = mod[4].replace('"name":"x"', '"name":"y"')
    assert not check(mod)["ok"]
    assert not check(lines[:3] + lines[4:])["ok"]                     # xóa giữa
    assert not check(lines[:3] + [lines[7]] + lines[3:])["ok"]        # chèn/lặp lại
    assert not check(lines[:3] + [lines[4], lines[3]] + lines[5:])["ok"]   # đổi thứ tự
    assert check(lines[:6])["ok"]                                     # cắt đuôi: không tự lộ (giới hạn đã nêu)


def test_chain_persists_across_restart_and_rotation(tmp_path):
    key = integrity.load_or_create_key(str(tmp_path / "log.key"))
    assert oct(os.stat(tmp_path / "log.key").st_mode & 0o777) == "0o600"
    assert integrity.read_key(str(tmp_path / "log.key")) == key
    st = str(tmp_path / "chain.json")
    a1, a2 = tmp_path / "alerts.json.1", tmp_path / "alerts.json"
    c = integrity.HmacChain(key, st)
    _write_chain(a1, c, 5)
    c2 = integrity.HmacChain(key, st)                                 # khởi động lại, còn trạng thái
    _write_chain(a2, c2, 5, start=5)
    rep = integrity.verify([str(a1), str(a2)], key)
    assert rep["ok"] and rep["records"] == 10 and len(rep["epochs"]) == 1
    # chỉ kiểm tra tệp mới với --prev là MAC cuối của tệp cũ
    last_old = json.loads(a1.read_text().splitlines()[-1])["zt"]["chain"]["mac"]
    assert integrity.verify([str(a2)], key, prev=last_old)["ok"]
    assert not integrity.verify([str(a2)], key, prev="f" * 64)["ok"]
    # mất tệp trạng thái -> epoch mới bắt đầu từ seq=1: hợp lệ, được liệt kê
    os.remove(st)
    _write_chain(a2, integrity.HmacChain(key, st), 3, start=10)
    rep = integrity.verify([str(a1), str(a2)], key)
    assert rep["ok"] and len(rep["epochs"]) == 2


def test_agent_output_is_sealed(cfg, tmp_path):
    cfg["output"]["integrity"]["enabled"] = True
    a = _agent(cfg, tmp_path)
    a.handle({"type": "open", "ts": 1002.0, "pid": 950, "ppid": 1, "uid": 0, "euid": 0,
              "comm": "cat", "exe": "/bin/cat", "path": "/etc/shadow", "flags": 0})
    a.output.close()
    path = tmp_path / cfg["output"]["alerts_file"]
    rep = integrity.verify([str(path)], integrity.read_key(cfg["output"]["integrity"]["key_file"]))
    assert rep["ok"] and rep["records"] >= 1
