const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);

let envData = null;
let pollTimer = null;

function toast(msg, type = "") {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast show " + type;
  clearTimeout(t._h);
  t._h = setTimeout(() => (t.className = "toast " + type), 2600);
}

async function api(url, opts = {}) {
  const r = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  return { ok: r.ok, status: r.status, data };
}

function setText(sel, v) { const e = $(sel); if (e) e.textContent = v; }

/* ---------- 环境识别 ---------- */
async function loadEnv() {
  const { ok, data } = await api("/api/env");
  if (!ok) { toast("环境检测失败", "err"); return; }
  envData = data;

  const sel = $("#ifaceSel");
  sel.innerHTML = "";
  (data.ifaces || []).forEach((it) => {
    const o = document.createElement("option");
    o.value = it.name;
    o.textContent = `${it.name}  (${it.ip}/${it.cidr.split("/")[1]})`;
    o.dataset.ip = it.ip; o.dataset.mac = it.mac; o.dataset.cidr = it.cidr;
    sel.appendChild(o);
  });
  const pick = data.selected || (data.ifaces || [])[0];
  if (pick) {
    sel.value = pick.name;
    applyIface(pick);
  }
  if (data.gateway && data.gateway.ip) {
    setText("#gwIp", data.gateway.ip);
    setText("#gwMac", data.gateway.mac || "解析中…");
    $("#gwInput").value = data.gateway.ip;
  }
  setText("#fwBadge", "IP转发: " + (data.ip_forward || "?"));
  if (!data.root) toast("警告：后端未以 root 运行，操作会失败", "err");
}

function applyIface(it) {
  setText("#localIp", it.ip);
  setText("#localMac", it.mac);
  setText("#subnet", it.cidr);
}

$("#ifaceSel")?.addEventListener("change", (e) => {
  const o = e.target.selectedOptions[0];
  if (!o) return;
  applyIface({ ip: o.dataset.ip, mac: o.dataset.mac, cidr: o.dataset.cidr });
});

$("#btnEnv")?.addEventListener("click", async () => {
  await loadEnv();
  toast("环境已重新检测", "ok");
});

/* ---------- 主机发现 ---------- */
async function doScan() {
  const iface = $("#ifaceSel").value;
  const btn = $("#btnScan");
  btn.disabled = true; btn.textContent = "扫描中…";
  setText("#scanHint", "正在发送 ARP 探测，请稍候…");
  const { ok, data } = await api("/api/scan", {
    method: "POST",
    body: JSON.stringify({ iface }),
  });
  btn.disabled = false; btn.textContent = "扫描局域网";
  if (!ok || !data.ok) {
    setText("#scanHint", "扫描失败：" + (data.error || "未知错误"));
    toast("扫描失败", "err");
    return;
  }
  const gw = data.gateway && data.gateway.ip ? data.gateway.ip : ($("#gwInput").value || "");
  const self = data.local_ip;
  const tbody = $("#hostTable tbody");
  tbody.innerHTML = "";
  if (!data.hosts.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty">未发现主机</td></tr>';
  }
  data.hosts.forEach((h) => {
    const tr = document.createElement("tr");
    let role = "", cls = "";
    if (h.ip === gw) { role = "网关"; cls = "gw"; }
    else if (h.ip === self) { role = "本机"; cls = "self"; }
    tr.innerHTML = `<td class="mono">${h.ip}</td>
      <td class="mono">${h.mac}</td>
      <td><span class="role ${cls}">${role || "主机"}</span></td>
      <td><button class="btn ghost sm pick">选为目标</button></td>`;
    tr.querySelector(".pick").onclick = () => {
      $("#targetIp").value = h.ip;
      $$("#hostTable tr").forEach((x) => x.classList.remove("sel"));
      tr.classList.add("sel");
      toast("已选择目标 " + h.ip, "ok");
    };
    tbody.appendChild(tr);
  });
  setText("#scanHint", `扫描完成，发现 ${data.hosts.length} 台主机（网段 ${data.cidr}）`);
}

$("#btnScan")?.addEventListener("click", doScan);

/* ---------- 攻击控制 ---------- */
async function startAttack() {
  const target_ip = $("#targetIp").value.trim();
  if (!target_ip) { toast("请先填写或选择目标 IP", "err"); return; }
  const body = {
    target_ip,
    gateway_ip: $("#gwInput").value.trim() || null,
    iface: $("#ifaceSel").value,
    auto_stop: parseInt($("#autoStop").value || "0", 10),
  };
  $("#btnStart").disabled = true;
  const { ok, data } = await api("/api/start", { method: "POST", body: JSON.stringify(body) });
  if (!ok || !data.ok) {
    $("#btnStart").disabled = false;
    toast("启动失败：" + (data.error || "未知错误"), "err");
    return;
  }
  toast(`已开始欺骗 ${data.target} ↔ ${data.gateway}`, "ok");
  setRunningUI(true);
}

async function stopAttack() {
  $("#btnStop").disabled = true;
  const { ok, data } = await api("/api/stop", { method: "POST" });
  $("#btnStop").disabled = false;
  if (!ok || !data.ok) { toast("停止失败", "err"); return; }
  toast("已停止并发送还原报文", "ok");
  setRunningUI(false);
}

$("#btnStart")?.addEventListener("click", startAttack);
$("#btnStop")?.addEventListener("click", stopAttack);

function setRunningUI(running) {
  $("#btnStart").disabled = running;
  $("#btnStop").disabled = !running;
  const pill = $("#statusPill");
  pill.textContent = running ? "● 欺骗中" : "● 空闲";
  pill.className = "pill " + (running ? "run" : "idle");
}

/* ---------- 状态轮询 ---------- */
function renderStatus(s) {
  setText("#fwBadge", "IP转发: " + (s.ip_forward || "?"));
  if (s.gateway_mac) setText("#gwMac", s.gateway_mac);
  setRunningUI(s.running);
  setText("#stSpoof", s.stats.spoof_sent || 0);
  setText("#stAlerts", s.alert_count || 0);
  setText("#stFlows", s.stats.target_flows || 0);
  setText("#stDns", s.stats.dns || 0);
  setText("#stTcp", s.stats.tcp || 0);
  setText("#stIcmp", s.stats.icmp || 0);

  if (s.running) {
    let e = `已运行 ${s.elapsed}s`;
    if (s.auto_stop > 0) e += ` / ${s.auto_stop}s（${Math.max(0, s.auto_stop - s.elapsed)}s 后自动停止）`;
    setText("#elapsed", e);
  } else {
    setText("#elapsed", s.started_at ? "已停止" : "已运行 0s");
  }

  // 告警
  const al = $("#alertLog");
  if (!s.alerts.length) {
    al.innerHTML = '<div class="empty">暂无告警</div>';
  } else {
    al.innerHTML = s.alerts.map((a) => {
      const cls = a.type === "IP-MAC冲突" ? "a-ipmac" : "a-multi";
      return `<div class="row"><span class="t">${a.t}</span><span class="${cls}">[${a.type}] ${a.msg}</span></div>`;
    }).join("");
  }
  setText("#alertCnt", s.alert_count ? `（共 ${s.alert_count} 条）` : "");

  // 流量
  const fl = $("#flowLog");
  if (!s.flows.length) {
    fl.innerHTML = '<div class="empty">暂无流量</div>';
  } else {
    fl.innerHTML = s.flows.map((f) =>
      `<div class="row"><span class="flow">${f.count}×</span> ${f.flow}</div>`).join("");
  }
}

async function poll() {
  const { ok, data } = await api("/api/status");
  if (ok) renderStatus(data);
}

function boot() {
  loadEnv();
  poll();
  pollTimer = setInterval(poll, 1500);
}

document.addEventListener("DOMContentLoaded", boot);
