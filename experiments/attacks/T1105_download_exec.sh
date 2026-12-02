#!/usr/bin/env bash
# T1105 + T1204.002 - tải "payload" qua HTTP rồi thực thi từ /tmp (payload = bản sao /bin/true)
. "$(dirname "$0")/common.sh"; require_lab
WWW="$LAB_DIR/www"; mkdir -p "$WWW"; cp /bin/true "$WWW/payload"
python3 -m http.server 8000 --bind 127.0.0.1 --directory "$WWW" >/dev/null 2>&1 &
HPID=$!; sleep 1
step T1105 "curl tải payload và thực thi /tmp/zt-payload"
t0=$(now)
curl -s -o /tmp/zt-payload http://127.0.0.1:8000/payload
chmod +x /tmp/zt-payload
/tmp/zt-payload
gt T1105 download_exec "$t0" "$(now)"
rm -f /tmp/zt-payload; kill "$HPID" 2>/dev/null
