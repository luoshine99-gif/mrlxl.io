#!/usr/bin/env bash
#
# 查看实验状态：监听端口、DHCP 租约、DNS 查询、捕获到的凭据。
#
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "===== 本机地址 ====="
ip -4 -brief addr show 2>/dev/null || true

echo
echo "===== 监听端口 (53/67/80/443) ====="
ss -tuln 2>/dev/null | grep -E ':(53|67|80|443)[[:space:]]' || echo "未发现监听"

echo
echo "===== 进程 ====="
pgrep -af 'dnsmasq|phish_server|dhcp_starve' || echo "未发现相关进程"

echo
echo "===== DHCP 租约 ====="
if [[ -s "$LAB_DIR/logs/dnsmasq.leases" ]]; then
  cat "$LAB_DIR/logs/dnsmasq.leases"
else
  echo "(暂无租约；目标可能还没 renew，或 DHCP 被 VMware 抢答)"
fi

echo
echo "===== 最近 DHCP 交互 ====="
grep -iE 'DHCP|DISCOVER|OFFER|REQUEST|ACK' "$LAB_DIR/logs/dnsmasq.log" 2>/dev/null | tail -n 20 || echo "(无)"

echo
echo "===== 最近 DNS 查询 ====="
grep -iE 'query|baidu' "$LAB_DIR/logs/dnsmasq.log" 2>/dev/null | tail -n 20 || echo "(无)"

echo
echo "===== 已捕获凭据 ====="
if [[ -s "$LAB_DIR/logs/credentials.log" ]]; then
  tail -n 20 "$LAB_DIR/logs/credentials.log"
else
  echo "(暂无；在 Win10 上打开 http://www.baidu.com 并提交登录表单后查看)"
fi

echo
echo "===== 最近 HTTP 访问 ====="
tail -n 15 "$LAB_DIR/logs/access.log" 2>/dev/null || echo "(无)"
