#!/usr/bin/env bash
# 启动 ARP 实验 Web 控制台（需要 root）
# 用法: sudo bash start.sh [端口]    未指定端口默认 8080
set -e
cd "$(dirname "$0")"
if [ "$(id -u)" -ne 0 ]; then
  echo "[-] 需要 root 权限运行:"
  echo "    sudo bash $(pwd)/start.sh [端口]"
  exit 1
fi
PORT="${1:-${PORT:-8080}}"
if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "[-] 端口非法: $PORT（应为 1-65535）"
  exit 1
fi
export PORT
echo "[*] 控制台地址: http://127.0.0.1:$PORT"
echo "[*] 仅本机可访问；按 Ctrl+C 退出会自动还原 ARP 缓存"
exec python3 app.py --port "$PORT"
