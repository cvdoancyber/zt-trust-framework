"""Kiểm tra sensors.bpf.c bằng clang với môi trường BCC giả lập (bỏ qua nếu không có clang).

Bắt lỗi cú pháp, sai tên trường, sai kiểu trong mã eBPF sau khi chỉnh sửa. KHÔNG thay thế việc
chạy thật bằng BCC trên nhân Linux (bộ xác minh - verifier - chỉ kiểm tra được khi nạp thật).
"""
import os
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "ztagent", "bpf", "sensors.bpf.c")
MOCK = os.path.join(HERE, "bpf_mock")
FEATURES = ["HAVE_EXEC", "HAVE_EXIT", "HAVE_EXECVE_SC", "HAVE_EXECVEAT_SC", "HAVE_OPENAT",
            "HAVE_OPENAT2", "HAVE_OPEN", "HAVE_CREAT", "HAVE_UNLINKAT", "HAVE_UNLINK",
            "HAVE_RENAMEAT2", "HAVE_RENAMEAT", "HAVE_RENAME", "HAVE_FCHMODAT", "HAVE_FCHMODAT2",
            "HAVE_CHMOD", "HAVE_FCHMOD", "HAVE_SOCKSTATE", "HAVE_BIND", "HAVE_COMMIT_CREDS",
            "HAVE_MODULE_TP", "HAVE_PTRACE", "HAVE_MEMFD", "HAVE_BPF_SC", "HAVE_KILL", "HAVE_IOURING",
            "HAVE_IOURING_SUBMIT_REQ", "HAVE_IOURING_SUBMIT_SQE", "HAVE_FENTRY_FILE_OPEN",
            "CONFIG_AUDIT"]


@pytest.mark.skipif(shutil.which("clang") is None, reason="không có clang")
@pytest.mark.parametrize("all_features", [True, False])
def test_bpf_source_compiles_against_mock(all_features, tmp_path):
    defs = [f"-D{f}" for f in FEATURES] if all_features else []
    cmd = ["clang", "-target", "bpf", "-O2", "-nostdinc", "-I", os.path.join(MOCK, "inc"),
           "-include", os.path.join(MOCK, "mock.h"), "-Wall", "-Wno-unused-function",
           "-Werror", *defs, "-c", SRC, "-o", str(tmp_path / "s.o")]
    r = subprocess.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
