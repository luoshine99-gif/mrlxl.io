#!/usr/bin/env bash
#
# 非 root 自检：启动一个临时副本的钓鱼 Web（18080），验证页面和凭据捕获。
#
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${SELFTEST_PORT:-18080}"
TMP="$(mktemp -d)"
PID=""
cleanup() {
  if [[ -n "${PID:-}" ]]; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

if ! command -v curl >/dev/null 2>&1; then
  echo "[SKIP] 未安装 curl"
  exit 0
fi

mkdir -p "$TMP/phishing" "$TMP/logs" "$TMP/run" "$TMP/clones"
cp "$LAB_DIR/phish_server.py" "$LAB_DIR/clone_store.py" "$TMP/"
cp "$LAB_DIR/phishing/index.html" "$TMP/phishing/"

python3 "$TMP/phish_server.py" --http-port "$PORT" --no-https \
  > "$TMP/logs/server.log" 2>&1 &
PID=$!

ready=0
for _ in $(seq 1 50); do
  if curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    ready=1
    break
  fi
  sleep 0.1
done
if [[ $ready -ne 1 ]] || ! kill -0 "$PID" 2>/dev/null; then
  echo "[FAIL] 钓鱼 Web 未启动"
  tail -n 20 "$TMP/logs/server.log" 2>/dev/null || true
  exit 1
fi

get_code="$(curl -s -o "$TMP/index.out" -w '%{http_code}' "http://127.0.0.1:$PORT/")"
post_code="$(curl -s -o /dev/null -w '%{http_code}' \
  --data-urlencode 'username=selftest_user' \
  --data-urlencode 'password=selftest_pass' \
  "http://127.0.0.1:$PORT/login")"

fail=0
[[ "$get_code" == "200" ]] || { echo "[FAIL] GET / => $get_code"; fail=1; }
[[ "$post_code" == "200" ]] || { echo "[FAIL] POST /login => $post_code"; fail=1; }
grep -q '百度' "$TMP/index.out" || { echo "[FAIL] 页面中未找到百度字样"; fail=1; }
grep -q '"username": "selftest_user"' "$TMP/logs/credentials.log" 2>/dev/null \
  || { echo "[FAIL] 未捕获 username"; fail=1; }
grep -q '"password": "selftest_pass"' "$TMP/logs/credentials.log" 2>/dev/null \
  || { echo "[FAIL] 未捕获 password"; fail=1; }

if [[ $fail -ne 0 ]]; then
  echo "--- server.log ---"
  tail -n 20 "$TMP/logs/server.log" 2>/dev/null || true
  echo "--- credentials.log ---"
  cat "$TMP/logs/credentials.log" 2>/dev/null || true
  exit 1
fi

echo "[PASS] GET=$get_code POST=$post_code，页面与凭据捕获正常"
cat "$TMP/logs/credentials.log"
