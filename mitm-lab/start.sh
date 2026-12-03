#!/usr/bin/env bash
#
# 一键启动：DHCP/DNS + 钓鱼 Web + Web 图形控制台。
#
#   ./start.sh                 启动服务和 Web 控制台
#   ./start.sh --gui-only      只启动 Web 控制台（服务稍后可在界面里启动）
#   WEB_BIND=0.0.0.0 ./start.sh   允许远程访问控制台（务必使用 token）
#
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $EUID -ne 0 ]]; then
  exec sudo -E bash "$LAB_DIR/start.sh" "$@"
fi

GUI_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --gui-only) GUI_ONLY=1 ;;
    -h|--help)
      echo "用法: $0 [--gui-only]"
      echo "环境变量: WEB_BIND=127.0.0.1 WEB_PORT=8080"
      exit 0
      ;;
    *)
      echo "未知参数: $arg" >&2
      exit 1
      ;;
  esac
done

mkdir -p "$LAB_DIR/logs" "$LAB_DIR/run"
if [[ ! -f "$LAB_DIR/lab.conf" ]]; then
  "$LAB_DIR/lab.sh" init
  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
    chown "$SUDO_USER" "$LAB_DIR/lab.conf" 2>/dev/null || true
  fi
fi

IFACE="$(ip route show default 2>/dev/null | awk '{print $5; exit}')"
IFACE="${IFACE:-eth0}"
KALI_IP="$(ip -4 -o addr show dev "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || true)"

if [[ $GUI_ONLY -eq 0 ]]; then
  echo "[1/2] 启动 DHCP / DNS / 钓鱼 Web ..."
  if ! "$LAB_DIR/lab.sh" setup; then
    echo "[!] 服务启动失败，但仍会启动 Web 控制台，可在界面中查看/修正配置" >&2
  fi
else
  echo "[i] --gui-only：跳过 DHCP/DNS/钓鱼服务启动"
fi

echo "[2/2] 启动 Web 控制台 ..."
# 始终重启控制台，确保加载磁盘上的最新代码（避免旧进程缺少新 API 返回 404）
if [[ -f "$LAB_DIR/run/web.pid" ]]; then
  OLD_PID="$(cat "$LAB_DIR/run/web.pid" 2>/dev/null || true)"
  if [[ -n "$OLD_PID" ]] && kill -0 "$OLD_PID" 2>/dev/null; then
    echo "[i] 停止旧 Web 控制台 PID $OLD_PID"
    kill "$OLD_PID" 2>/dev/null || true
    sleep 0.4
  fi
  rm -f "$LAB_DIR/run/web.pid"
fi
pkill -f "$LAB_DIR/webui.py" 2>/dev/null || true
nohup python3 "$LAB_DIR/webui.py" >> "$LAB_DIR/logs/web.log" 2>&1 &
echo $! > "$LAB_DIR/run/web.pid"

TOKEN=""
for _ in $(seq 1 60); do
  if [[ -s "$LAB_DIR/run/gui.token" ]]; then
    TOKEN="$(cat "$LAB_DIR/run/gui.token")"
    break
  fi
  sleep 0.1
done

PORT="${WEB_PORT:-8080}"
BIND="${WEB_BIND:-127.0.0.1}"
healthy=0
for _ in $(seq 1 60); do
  if [[ "$(curl -s "http://127.0.0.1:$PORT/healthz" 2>/dev/null || true)" == "ok" ]]; then
    healthy=1
    break
  fi
  sleep 0.1
done

if [[ $healthy -ne 1 ]]; then
  echo "[!] Web 控制台未响应，查看 logs/web.log" >&2
  tail -n 20 "$LAB_DIR/logs/web.log" >&2 || true
  exit 1
fi

LOCAL_URL="http://127.0.0.1:$PORT/?token=$TOKEN"
echo
echo "================ 启动完成 ================"
echo "Web 控制台（本机）: $LOCAL_URL"
if [[ "$BIND" == "0.0.0.0" ]]; then
  echo "Web 控制台（远程）: http://${KALI_IP:-<Kali-IP>}:$PORT/?token=$TOKEN"
  echo "[!] 控制台绑定在 0.0.0.0，请只在可信实验网络中使用"
else
  echo "如需远程访问: ssh -L $PORT:127.0.0.1:$PORT kali@${KALI_IP:-<Kali-IP>}"
fi
echo "令牌文件: $LAB_DIR/run/gui.token"
echo "停止: sudo $LAB_DIR/stop.sh"
echo "=========================================="

if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] && command -v xdg-open >/dev/null 2>&1; then
  xdg-open "$LOCAL_URL" >/dev/null 2>&1 &
fi
