"""Đánh giá tư thế thiết bị (device posture) -> hệ số P_h in (0, 1] nhân vào Trust Score của nút.

Các yếu tố:
    - nhân bị "taint" (module ngoài cây/không ký/độc quyền)
    - không có LSM ở chế độ cưỡng chế (AppArmor hoặc SELinux enforcing)
    - Secure Boot tắt (mặc định hệ số 1.0 = không phạt, bật khi môi trường hỗ trợ)
    - cảm biến suy giảm (tỷ lệ mất sự kiện vượt ngưỡng) -> mất khả năng quan sát
"""
from __future__ import annotations

import os

from . import util

TAINT_FLAGS = {0: "P(proprietary)", 1: "F(forced load)", 12: "O(out-of-tree)",
               13: "E(unsigned)", 15: "K(livepatch)"}
EFI_SB = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"


def kernel_taint():
    v = util.proc_int("/proc/sys/kernel/tainted", 0)
    flags = [name for bit, name in TAINT_FLAGS.items() if v & (1 << bit)]
    return v, flags


def lsm_status() -> dict:
    st = {"lsm": util.read_text("/sys/kernel/security/lsm").strip(), "apparmor": False,
          "selinux": False}
    if util.read_text("/sys/module/apparmor/parameters/enabled").strip() == "Y":
        profiles = util.read_text("/sys/kernel/security/apparmor/profiles", 1 << 20)
        st["apparmor"] = "(enforce)" in profiles or bool(profiles)
    if util.read_text("/sys/fs/selinux/enforce").strip() == "1":
        st["selinux"] = True
    return st


def secure_boot():
    try:
        with open(EFI_SB, "rb") as fh:
            data = fh.read()
        return len(data) >= 5 and data[4] == 1
    except OSError:
        return None if not os.path.isdir("/sys/firmware/efi") else False


class Posture:
    def __init__(self, cfg: dict, live: bool = True):
        self.cfg = cfg["posture"]
        self.live = live
        self.factor = 1.0
        self.details: dict = {}

    def evaluate(self, drop_rate: float = 0.0) -> float:
        if not self.cfg.get("enabled", True):
            self.factor, self.details = 1.0, {"enabled": False}
            return 1.0
        f = 1.0
        det = {"drop_rate": round(drop_rate, 5)}
        if self.live:
            tv, tflags = kernel_taint()
            det["kernel_taint"] = tv
            det["kernel_taint_flags"] = tflags
            if tflags:
                f *= float(self.cfg["tainted_kernel"])
            lsm = lsm_status()
            det.update({"lsm": lsm["lsm"], "apparmor": lsm["apparmor"], "selinux": lsm["selinux"]})
            if not (lsm["apparmor"] or lsm["selinux"]):
                f *= float(self.cfg["no_lsm"])
            sb = secure_boot()
            det["secure_boot"] = "unknown" if sb is None else ("on" if sb else "off")
            if sb is False:
                f *= float(self.cfg["secure_boot_off"])
        if drop_rate > float(self.cfg["drop_rate_threshold"]):
            f *= float(self.cfg["sensor_degraded"])
            det["sensor_degraded"] = True
        f = max(float(self.cfg["floor"]), min(1.0, f))
        self.factor, self.details = f, det
        return f
