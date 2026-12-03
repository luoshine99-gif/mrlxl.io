#!/usr/bin/env bash
#
# 在隔离网络命名空间内运行，验证 dnsmasq 的 MAC 过滤和 DORA 语义。
# 由 tests/selftest_dhcp.sh 通过 unshare -Urn 调用，不影响真实网段。
#
set -euo pipefail

: "${TEST_TMP:?TEST_TMP 未设置}"
: "${LAB_DIR:?LAB_DIR 未设置}"
: "${NODROP_SO:?NODROP_SO 未设置}"

ip link set lo up
ip link add veth0 type veth peer name veth1
ip addr add 10.9.9.1/24 dev veth0
ip addr add 10.9.9.2/24 dev veth1
ip link set veth0 up
ip link set veth1 up

CONF="$TEST_TMP/dnsmasq.conf"
cat > "$CONF" <<EOF
# 与真实 setup.sh 生成的 DHCP 指令保持一致（仅接口/网段不同）
interface=veth0
bind-interfaces
user=root
group=root
no-ping
pid-file=$TEST_TMP/dnsmasq.pid
dhcp-leasefile=$TEST_TMP/dnsmasq.leases
dhcp-authoritative
dhcp-host=02:00:00:00:00:01,10.9.9.50
dhcp-ignore=tag:!known
dhcp-range=10.9.9.50,10.9.9.60,255.255.255.0,10m
dhcp-option=3,10.9.9.1
dhcp-option=6,10.9.9.1
log-dhcp
log-facility=$TEST_TMP/dnsmasq.log
port=0
EOF

dnsmasq --test --conf-file="$CONF" >/dev/null
LD_PRELOAD="$NODROP_SO" dnsmasq --conf-file="$CONF"
sleep 0.5

set +e
python3 "$LAB_DIR/tests/dhcp_client.py" \
  --iface veth1 \
  --known-mac 02:00:00:00:00:01 \
  --unknown-mac 02:00:00:00:00:02 \
  --expected-ip 10.9.9.50 \
  --server-ip 10.9.9.1
rc=$?
set -e

if [[ -f "$TEST_TMP/dnsmasq.pid" ]]; then
  kill "$(cat "$TEST_TMP/dnsmasq.pid")" 2>/dev/null || true
fi
sleep 0.2

echo "--- dnsmasq DHCP 关键日志 ---"
grep -E 'DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPACK|ignored' \
  "$TEST_TMP/dnsmasq.log" 2>/dev/null | tail -n 20 || true

exit $rc
