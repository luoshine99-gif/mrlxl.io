#!/usr/bin/env bash
# 端到端自测：启动后端 -> 环境/扫描 -> 对 192.168.80.142 欺骗 ~8s -> 停止还原 -> 校验
# 用法: sudo bash selftest.sh
set -u
cd "$(dirname "$0")"
PORT=8081
export PORT
TGT="${TGT:-192.168.80.142}"

python3 app.py >/tmp/arpweb_selftest.log 2>&1 &
APP=$!
cleanup(){ kill "$APP" 2>/dev/null; wait "$APP" 2>/dev/null; }
trap cleanup EXIT

for _ in $(seq 1 40); do
  curl -s "http://127.0.0.1:$PORT/api/status" >/dev/null 2>&1 && break
  sleep 0.25
done

echo "== 1) 环境识别 =="
curl -s "http://127.0.0.1:$PORT/api/env" | python3 -c "import sys,json;d=json.load(sys.stdin);print(' 网关:',d['gateway']);print(' 网卡:',[(i['name'],i['ip'],i['mac']) for i in d['ifaces']])"

echo "== 2) 扫描局域网 =="
curl -s -X POST "http://127.0.0.1:$PORT/api/scan" -H 'Content-Type: application/json' -d '{}' \
 | python3 -c "import sys,json;d=json.load(sys.stdin);print(' hosts=',len(d.get('hosts',[])));[print('  ',h['ip'],h['mac']) for h in d.get('hosts',[])[:12]]"

echo "== 3) 一键开始欺骗 $TGT (~8s, 不自动停止) =="
curl -s -X POST "http://127.0.0.1:$PORT/api/start" -H 'Content-Type: application/json' \
 -d "{\"target_ip\":\"$TGT\",\"auto_stop\":0}" | python3 -m json.tool

for n in 1 2 3 4; do
  sleep 2
  curl -s "http://127.0.0.1:$PORT/api/status" | python3 -c "import sys,json;d=json.load(sys.stdin);print('  t=%ss running=%s spoof=%s alerts=%s flows=%s fwd=%s'%($((n*2)),d['running'],d['stats']['spoof_sent'],d['alert_count'],d['stats']['target_flows'],d['ip_forward']))" 2>/dev/null || true
done

echo "== 4) 一键停止并还原 =="
curl -s -X POST "http://127.0.0.1:$PORT/api/stop" | python3 -m json.tool
sleep 1

echo "== 5) 还原后校验 =="
echo " ip_forward = $(cat /proc/sys/net/ipv4/ip_forward)"
ip neigh | grep -E '192\.168\.80\.(2|142)' || true
echo "== 自测完成 =="
