#!/usr/bin/env bash
#
# 非 root 自检：在隔离 user+network namespace 中启动 dnsmasq，
# 验证“只服务登记 MAC”和完整 DORA，不影响真实网段。
#
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

for c in unshare gcc dnsmasq python3; do
  if ! command -v "$c" >/dev/null 2>&1; then
    echo "[SKIP] 缺少 $c，跳过 DHCP 隔离自检"
    exit 0
  fi
done

if ! python3 -c 'import scapy' >/dev/null 2>&1; then
  echo "[SKIP] 缺少 python3-scapy，跳过 DHCP 隔离自检"
  exit 0
fi

if ! unshare -Urn true >/dev/null 2>&1; then
  echo "[SKIP] 内核不允许无特权 user namespace，跳过 DHCP 隔离自检"
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if ! gcc -shared -fPIC -O2 -o "$TMP/nodrop.so" "$LAB_DIR/tests/nodrop.c"; then
  echo "[FAIL] 编译测试桩失败"
  exit 1
fi

export TEST_TMP="$TMP"
export NODROP_SO="$TMP/nodrop.so"
export LAB_DIR

unshare -Urn bash "$LAB_DIR/tests/netns_dhcp_test.sh"
