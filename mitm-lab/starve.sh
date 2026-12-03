#!/usr/bin/env bash
#
# 占满 VMware NAT 的 DHCP 地址池，确保目标 release/renew 时只能拿到 Kali 的 OFFER。
# 用法: sudo ./starve.sh
#
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IFACE="${IFACE:-$(ip route show default 2>/dev/null | awk '{print $5; exit}')}"
IFACE="${IFACE:-eth0}"

if [[ $EUID -ne 0 ]]; then
  echo "请用 sudo 运行: sudo $0" >&2
  exit 1
fi

exec python3 "$LAB_DIR/dhcp_starve.py" --iface "$IFACE" "$@"
