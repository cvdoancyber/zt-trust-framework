import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ztagent.config import load_config  # noqa: E402


@pytest.fixture
def cfg(tmp_path):
    c = load_config(os.path.join(ROOT, "config", "ztagent.yaml"))
    c["agent"]["rules_paths"] = [os.path.join(ROOT, "rules")]
    c["agent"]["hostname"] = "testhost"
    c["agent"]["log_dir"] = str(tmp_path)
    c["agent"]["state_dir"] = ""
    c["api"]["enabled"] = False
    c["context"]["admin_users"] = ["admin"]        # tài khoản quản trị trong dữ liệu mô phỏng
    c["output"]["integrity"]["key_file"] = str(tmp_path / "log.key")   # không đụng /etc
    return c
