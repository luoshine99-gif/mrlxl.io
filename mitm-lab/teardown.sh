#!/usr/bin/env bash
#
# 停止伪造 DHCP/DNS/钓鱼 Web，并移除本实验添加的 iptables 规则。
#
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IFACE="${IFACE:-$(ip route show default 2>/dev/null | awk '{print $5; exit}')}"
IFACE="${IFACE:-eth0}"

if [[ $EUID -ne 0 ]]; then
  echo "请用 sudo 运行: sudo $0" >&2
  exit 1
fi

CIDR="$(ip -4 -o addr show dev "$IFACE" 2>/dev/null | awk '{print $4}' | head -n1 || true)"
SUBNET=""
if [[ -n "$CIDR" ]]; then
  SUBNET="$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$CIDR")"
fi

# 1. 停止 DHCP 池耗尽（如果正在跑）
pkill -f "$LAB_DIR/dhcp_starve.py" 2>/dev/null || true

# 2. 停止钓鱼 Web
if [[ -f "$LAB_DIR/run/phish.pid" ]]; then
  kill "$(cat "$LAB_DIR/run/phish.pid")" 2>/dev/null || true
fi
pkill -f "$LAB_DIR/phish_server.py" 2>/dev/null || true

# 3. 停止 dnsmasq
if [[ -f "$LAB_DIR/run/dnsmasq.pid" ]]; then
  kill "$(cat "$LAB_DIR/run/dnsmasq.pid")" 2>/dev/null || true
fi
pkill -f "$LAB_DIR/run/dnsmasq.conf" 2>/dev/null || true
pkill -x dnsmasq 2>/dev/null || true

# 4. 移除 iptables 规则
if [[ -n "$SUBNET" ]]; then
  iptables -t nat -D POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE 2>/dev/null || true
  iptables -D FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
  iptables -D FORWARD -i "$IFACE" -o "$IFACE" -s "$SUBNET" -j ACCEPT 2>/dev/null || true
  iptables -D FORWARD -i "$IFACE" -o "$IFACE" -d "$SUBNET" -j ACCEPT 2>/dev/null || true
fi

# 5. 恢复 ip_forward 原值（如果记录了）
if [[ -f "$LAB_DIR/run/ip_forward.orig" ]]; then
  orig="$(cat "$LAB_DIR/run/ip_forward.orig" || echo 1)"
  sysctl -w net.ipv4.ip_forward="$orig" >/dev/null 2>&1 || true
fi

echo "[+] 已停止本实验服务。"
echo "    目标 Win10 若仍在用 10 分钟租约，请在 Win10 上执行:"
echo "      ipconfig /release && ipconfig /renew"
echo "    以恢复 VMware NAT 的正常网络。"
echo "    如果你曾在宿主机上停止 VMware DHCP 服务，请记得重新启动它。"
