#!/usr/bin/env bash
#
# 非 root 自检：启动临时 dnsmasq（127.0.0.1:15353），验证：
#   A    www.baidu.com      -> 劫持地址
#   AAAA www.baidu.com      -> 无答案、无 CNAME（local= 生效）
#   A    www.a.shifen.com   -> 劫持地址（CNAME 目标域）
#
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${SELFTEST_DNS_PORT:-15353}"

for c in dnsmasq gcc dig; do
  if ! command -v "$c" >/dev/null 2>&1; then
    echo "[SKIP] 缺少 $c，跳过 DNS 自检"
    exit 0
  fi
done

TMP="$(mktemp -d)"
PID=""
cleanup() {
  if [[ -n "${PID:-}" ]]; then
    kill "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

if ! gcc -shared -fPIC -O2 -o "$TMP/nodrop.so" "$LAB_DIR/tests/nodrop.c"; then
  echo "[FAIL] 编译测试桩失败"
  exit 1
fi

CONF="$TMP/dnsmasq.conf"
cat > "$CONF" <<EOF
port=$PORT
listen-address=127.0.0.1
bind-interfaces
user=root
group=root
no-resolv
server=114.114.114.114
local=/baidu.com/
address=/baidu.com/127.0.0.1
address=/shifen.com/127.0.0.1
filter-AAAA
pid-file=$TMP/dnsmasq.pid
log-facility=$TMP/dnsmasq.log
EOF

LD_PRELOAD="$TMP/nodrop.so" dnsmasq --conf-file="$CONF"
sleep 0.4
PID="$(cat "$TMP/dnsmasq.pid" 2>/dev/null || true)"

a_record="$(dig +short A www.baidu.com @127.0.0.1 -p "$PORT")"
aaaa_answer="$(dig AAAA www.baidu.com @127.0.0.1 -p "$PORT" +noall +answer)"
cname_target="$(dig +short A www.a.shifen.com @127.0.0.1 -p "$PORT")"

fail=0
[[ "$a_record" == "127.0.0.1" ]] || {
  echo "[FAIL] A www.baidu.com => '${a_record}'，预期 127.0.0.1"
  fail=1
}
[[ -z "$aaaa_answer" ]] || {
  echo "[FAIL] AAAA www.baidu.com 仍有答案/CNAME:"
  echo "$aaaa_answer"
  fail=1
}
[[ "$cname_target" == "127.0.0.1" ]] || {
  echo "[FAIL] A www.a.shifen.com => '${cname_target}'，预期 127.0.0.1"
  fail=1
}

if [[ $fail -ne 0 ]]; then
  echo "--- dnsmasq.log ---"
  tail -n 20 "$TMP/dnsmasq.log" 2>/dev/null || true
  exit 1
fi

echo "[PASS] A=127.0.0.1；AAAA 无答案/CNAME；CNAME 目标域也被劫持"
