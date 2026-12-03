#!/usr/bin/env bash
#
# 停止 Web 控制台、DHCP/DNS 和钓鱼 Web。
#
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $EUID -ne 0 ]]; then
  exec sudo -E bash "$LAB_DIR/stop.sh" "$@"
fi

if [[ -f "$LAB_DIR/run/web.pid" ]]; then
  PID="$(cat "$LAB_DIR/run/web.pid" 2>/dev/null || true)"
  if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null || true
  fi
  rm -f "$LAB_DIR/run/web.pid"
fi
pkill -f "$LAB_DIR/webui.py" 2>/dev/null || true

"$LAB_DIR/lab.sh" teardown || true

echo "[+] 已停止 Web 控制台和 DHCP/DNS/钓鱼服务。"
