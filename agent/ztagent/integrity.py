"""Chuỗi HMAC cho nhật ký cảnh báo (phát hiện sửa/xóa/chèn bản ghi).

Mỗi bản ghi ghi ra alerts.json được gắn ``zt.chain``:

    {"epoch": <id chuỗi>, "seq": n, "prev": mac_{n-1}, "mac": mac_n}
    mac_n = HMAC-SHA256(K, epoch | n | mac_{n-1} | JSON_chuẩn_tắc(bản ghi không có zt.chain))

JSON chuẩn tắc: khóa sắp xếp, không khoảng trắng, UTF-8 — tính trên chính bản ghi sau
khi đã tuần tự hóa/giải tuần tự (giống hệt cách bộ kiểm tra đọc lại), nên kiểu dữ
liệu Python đặc thù không làm lệch kết quả.

Thuộc tính đạt được (khi khóa K không lộ): sửa nội dung, xóa hoặc chèn bản ghi ở giữa,
đổi thứ tự đều bị ``verify`` phát hiện; trạng thái (seq, mac cuối) được lưu để chuỗi
nối tiếp qua khởi động lại và xoay vòng tệp. Giới hạn: cắt bỏ phần ĐUÔI nhật ký không
tự lộ ra từ một tệp — cần đối chiếu với SIEM (bản ghi đã chuyển đi, heartbeat định kỳ
mang seq). Kẻ tấn công có root đọc được K có thể giả mạo chuỗi; vì vậy nên chuyển
nhật ký về SIEM gần thời gian thực và giữ bản sao khóa ở phía SIEM.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets

log = logging.getLogger("ztagent.integrity")

ZERO = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str).encode("utf-8")


def _strip_chain(rec: dict) -> dict:
    z = dict(rec.get("zt") or {})
    z.pop("chain", None)
    out = dict(rec)
    out["zt"] = z
    return out


def compute_mac(key: bytes, epoch: str, seq: int, prev: str, rec: dict) -> str:
    msg = f"{epoch}|{seq}|{prev}|".encode("utf-8") + canonical(_strip_chain(rec))
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def read_key(path: str) -> bytes:
    with open(path, "rb") as fh:
        raw = fh.read().strip()
    try:
        return bytes.fromhex(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return raw


def load_or_create_key(path: str) -> bytes:
    """Đọc khóa (hex hoặc nhị phân). Nếu chưa có thì sinh 32 byte ngẫu nhiên, quyền 0600."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read().strip()
        try:
            return bytes.fromhex(raw.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            return raw
    except FileNotFoundError:
        pass
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(key.hex() + "\n")
    log.warning("đã sinh khóa HMAC mới tại %s — sao chép sang phía SIEM để kiểm tra nhật ký", path)
    return key


class HmacChain:
    def __init__(self, key: bytes, state_path: str = "", persist_every: int = 1):
        self.key = key
        self.state_path = state_path
        self.persist_every = max(1, int(persist_every))
        self.epoch, self.seq, self.prev = secrets.token_hex(8), 0, ZERO
        if state_path:
            try:
                with open(state_path, "r", encoding="utf-8") as fh:
                    st = json.load(fh)
                self.epoch, self.seq, self.prev = str(st["epoch"]), int(st["seq"]), str(st["prev"])
            except (OSError, ValueError, KeyError):
                pass

    def seal(self, rec: dict) -> dict:
        """Gắn zt.chain vào bản ghi (trả về bản ghi đã chuẩn hóa JSON)."""
        norm = json.loads(json.dumps(rec, ensure_ascii=False, default=str))
        self.seq += 1
        mac = compute_mac(self.key, self.epoch, self.seq, self.prev, norm)
        norm.setdefault("zt", {})["chain"] = {"epoch": self.epoch, "seq": self.seq,
                                              "prev": self.prev, "mac": mac}
        self.prev = mac
        if self.state_path and self.seq % self.persist_every == 0:
            self.save()
        return norm

    def save(self):
        if not self.state_path:
            return
        tmp = self.state_path + ".tmp"
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.state_path)), exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"epoch": self.epoch, "seq": self.seq, "prev": self.prev}, fh)
            os.replace(tmp, self.state_path)
        except OSError as e:
            log.warning("không lưu được trạng thái chuỗi HMAC: %s", e)


def verify(paths, key: bytes, prev: str | None = None) -> dict:
    """Kiểm tra một hoặc nhiều tệp (theo thứ tự thời gian, vd alerts.json.2 alerts.json.1 alerts.json).

    Trả về {"ok", "records", "unsealed", "epochs", "errors": [...], "last": {...}}.
    Một epoch mới (seq=1, prev=0…0) được chấp nhận và liệt kê (agent khởi động lại không
    còn tệp trạng thái); mọi đứt gãy khác là lỗi.
    """
    errors, epochs = [], []
    n = unsealed = 0
    cur_epoch, cur_seq, cur_prev = None, None, prev
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    errors.append({"file": path, "line": lineno, "error": "JSON hỏng"})
                    continue
                ch = (rec.get("zt") or {}).get("chain")
                if not ch:
                    unsealed += 1
                    continue
                n += 1
                epoch, seq, p, mac = ch.get("epoch"), int(ch.get("seq", 0)), ch.get("prev"), ch.get("mac")
                where = {"file": path, "line": lineno, "seq": seq}
                if compute_mac(key, epoch, seq, p, rec) != mac:
                    errors.append(dict(where, error="MAC sai (nội dung bị sửa hoặc khóa không đúng)"))
                if cur_epoch is None:
                    if seq == 1 and p == ZERO:
                        epochs.append({"epoch": epoch, "file": path, "line": lineno})
                    elif cur_prev is not None and p != cur_prev:
                        errors.append(dict(where, error="prev không khớp giá trị --prev đã cho"))
                    else:
                        epochs.append({"epoch": epoch, "file": path, "line": lineno,
                                       "resumed_at_seq": seq})
                elif epoch != cur_epoch:
                    if seq == 1 and p == ZERO:
                        epochs.append({"epoch": epoch, "file": path, "line": lineno})
                    else:
                        errors.append(dict(where, error="đổi epoch giữa chừng không bắt đầu từ seq=1"))
                else:
                    if seq != cur_seq + 1:
                        errors.append(dict(where, error=f"đứt chuỗi: mong đợi seq={cur_seq + 1}"))
                    if p != cur_prev:
                        errors.append(dict(where, error="prev không khớp MAC bản ghi trước"))
                cur_epoch, cur_seq, cur_prev = epoch, seq, mac
    return {"ok": not errors and n > 0, "records": n, "unsealed": unsealed, "epochs": epochs,
            "errors": errors[:50], "error_count": len(errors),
            "last": {"epoch": cur_epoch, "seq": cur_seq, "mac": cur_prev}}
