/* DHCP / DNS MITM Lab - Web 控制台前端（无第三方依赖） */
(() => {
  "use strict";

  const CONFIG_KEYS = [
    "IFACE", "TARGET_MAC", "TARGET_IP", "DHCP_GATEWAY",
    "POOL_START", "POOL_END", "PHISH_DOMAIN", "EXTRA_SPOOF_DOMAINS",
    "UPSTREAM_DNS_1", "UPSTREAM_DNS_2", "KALI_USER",
  ];

  const ACTION_BUTTONS = [
    "#btn-start", "#btn-stop", "#btn-restart", "#btn-starve",
    "#btn-save", "#btn-save-restart", "#btn-clear-creds", "#btn-clone",
  ];

  let lastStatus = null;
  let activeTab = "dashboard";
  let configLoaded = false;
  let busy = false;
  let statusFailures = 0;
  let lastStarveFinished = null;
  let toastTimer = null;

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  async function api(path, options = {}) {
    const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
    const res = await fetch(path, {
      credentials: "same-origin",
      ...options,
      headers,
    });
    if (res.status === 401) {
      window.location = "/login";
      throw new Error("unauthorized");
    }
    let data;
    try {
      data = await res.json();
    } catch (err) {
      data = { ok: false, error: "控制台返回了无效响应" };
    }
    return { res, data };
  }

  function showToast(message, type = "ok") {
    const el = $("#toast");
    el.textContent = message;
    el.className = "toast " + type;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 4200);
  }

  function showOutput(text) {
    const el = $("#action-output");
    if (!text) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.textContent = text;
    el.classList.remove("hidden");
  }

  function setBusy(value) {
    busy = value;
    ACTION_BUTTONS.forEach((sel) => {
      const el = $(sel);
      if (el) el.disabled = value;
    });
  }

  function setCard(dotSel, valueSel, detailSel, ok, value, detail) {
    const dot = $(dotSel);
    if (dot) dot.className = "dot " + (ok ? "ok" : "bad");
    const v = $(valueSel);
    if (v) v.textContent = value;
    const d = $(detailSel);
    if (d) d.textContent = detail;
  }

  function formatRemaining(seconds) {
    if (!seconds || seconds <= 0) return "已到期";
    const m = Math.floor(seconds / 60);
    const s = seconds % 60;
    if (m >= 60) {
      const h = Math.floor(m / 60);
      return `${h}小时${m % 60}分`;
    }
    return `${m}分${String(s).padStart(2, "0")}秒`;
  }

  function truncate(text, max) {
    const s = String(text || "");
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  }

  function renderKV(container, entries) {
    container.textContent = "";
    const dl = document.createElement("dl");
    entries.forEach(([label, value]) => {
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = value === undefined || value === null || value === "" ? "—" : String(value);
      dl.appendChild(dt);
      dl.appendChild(dd);
    });
    container.appendChild(dl);
  }

  function renderStatus(s) {
    lastStatus = s;
    $("#last-updated").textContent = "更新于 " + (s.time || "");
    $("#clock").textContent = new Date().toLocaleTimeString();

    const ports = s.ports || {};
    setCard(
      "#dot-dns", "#status-dns", "#status-dns-detail",
      !!s.services.dnsmasq,
      s.services.dnsmasq ? "运行中" : "已停止",
      `UDP 53 ${ports["53"] ? "监听" : "未监听"} · UDP 67 ${ports["67"] ? "监听" : "未监听"}`
    );
    const served = s.active_clone ? s.active_clone.domain : "内置钓鱼页";
    setCard(
      "#dot-phish", "#status-phish", "#status-phish-detail",
      !!s.services.phish,
      s.services.phish ? "运行中" : "已停止",
      `TCP 80 ${ports["80"] ? "监听" : "未监听"} · TCP 443 ${ports["443"] ? "监听" : "未监听"} · ${served}`
    );

    const lease = s.target_lease;
    if (lease) {
      setCard(
        "#dot-target", "#status-target", "#status-target-detail",
        true,
        lease.ip,
        `${lease.mac}${lease.hostname ? " · " + lease.hostname : ""} · 剩余 ${formatRemaining(lease.remaining)}`
      );
    } else {
      setCard(
        "#dot-target", "#status-target", "#status-target-detail",
        false,
        "暂无租约",
        "等待目标执行 ipconfig /release && /renew"
      );
    }

    const full = s.gateway_mode === "full";
    setCard(
      "#dot-gateway", "#status-gateway", "#status-gateway-detail",
      true,
      full ? "完整网关 MITM" : "仅 DNS 劫持",
      full
        ? `网关 ${s.kali_ip || "Kali"} · DNS ${s.kali_ip || "Kali"}`
        : `网关 ${s.config.DHCP_GATEWAY || "?"} · DNS ${s.kali_ip || "Kali"}`
    );

    renderKV($("#target-info"), [
      ["目标 MAC", s.config.TARGET_MAC],
      ["目标 IP", s.config.TARGET_IP],
      ["目标租约", lease ? `${lease.ip}（剩余 ${formatRemaining(lease.remaining)}）` : "暂无"],
      ["ARP", s.target_arp || "—"],
      ["Kali IP", s.kali_ip || "—"],
      ["接口", s.iface || s.config.IFACE || "—"],
    ]);

    renderKV($("#config-summary"), [
      ["钓鱼域名", s.config.PHISH_DOMAIN],
      ["额外劫持域", s.config.EXTRA_SPOOF_DOMAINS || "—"],
      ["地址池", `${s.config.POOL_START} - ${s.config.POOL_END}`],
      ["网关模式", full ? "Kali（完整 MITM）" : `真实网关 ${s.config.DHCP_GATEWAY}`],
      ["上游 DNS", `${s.config.UPSTREAM_DNS_1} / ${s.config.UPSTREAM_DNS_2}`],
      ["dnsmasq 用户", s.config.KALI_USER],
    ]);

    renderLeases(s.leases || []);
    renderCredentials(s.credentials || []);
    renderStarve(s.starve || {});
    renderClones(s);
    renderCloneJob(s);

    if (!configLoaded) {
      fillConfigForm(s.config || {});
      configLoaded = true;
    }
  }

  function renderLeases(leases) {
    const table = $("#leases-table");
    table.textContent = "";
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    ["剩余", "IP", "MAC", "主机名"].forEach((label) => {
      const th = document.createElement("th");
      th.textContent = label;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    if (!leases.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "empty";
      td.textContent = "暂无租约";
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      leases.forEach((lease) => {
        const tr = document.createElement("tr");
        const cells = [
          formatRemaining(lease.remaining),
          lease.ip,
          lease.mac,
          lease.hostname || "—",
        ];
        cells.forEach((value, index) => {
          const td = document.createElement("td");
          if (index === 1 || index === 2) td.className = "mono";
          td.textContent = value;
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
    $("#lease-count").textContent = `${leases.length} 条`;
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(1)} MB`;
  }

  function renderClones(s) {
    const clones = s.clones || [];
    const active = s.active_clone;
    $("#active-clone-info").textContent = active
      ? `当前使用: ${active.domain || active.id}`
      : "当前使用: 内置钓鱼页";
    $("#btn-clone-deactivate").disabled = !active;

    const table = $("#clones-table");
    table.textContent = "";
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    ["域名", "克隆时间", "资源", "状态", "操作"].forEach((label) => {
      const th = document.createElement("th");
      th.textContent = label;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    if (!clones.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty";
      td.textContent = "暂无克隆；在上方输入域名开始克隆";
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      clones.forEach((clone) => {
        const tr = document.createElement("tr");

        const domainTd = document.createElement("td");
        domainTd.textContent = clone.domain || clone.id || "—";
        tr.appendChild(domainTd);

        const createdTd = document.createElement("td");
        createdTd.className = "mono";
        createdTd.textContent = clone.created || "—";
        tr.appendChild(createdTd);

        const resourcesTd = document.createElement("td");
        resourcesTd.textContent = `${clone.files || 0} 个 / ${formatBytes(clone.bytes)}`;
        tr.appendChild(resourcesTd);

        const statusTd = document.createElement("td");
        const badge = document.createElement("span");
        badge.className = "badge" + (clone.active ? " ok" : "");
        badge.textContent = clone.active ? "已启用" : "未启用";
        statusTd.appendChild(badge);
        tr.appendChild(statusTd);

        const actionsTd = document.createElement("td");
        const actions = document.createElement("div");
        actions.className = "row-actions";

        const preview = document.createElement("a");
        preview.className = "btn ghost small";
        preview.href = "/preview/" + encodeURIComponent(clone.id) + "/";
        preview.target = "_blank";
        preview.rel = "noopener";
        preview.textContent = "预览";
        actions.appendChild(preview);

        const activate = document.createElement("button");
        activate.className = "btn ghost small";
        activate.textContent = clone.active ? "已启用" : "启用";
        activate.disabled = clone.active;
        activate.addEventListener("click", () => activateClone(clone.id));
        actions.appendChild(activate);

        const remove = document.createElement("button");
        remove.className = "btn danger small";
        remove.textContent = "删除";
        remove.addEventListener("click", () => deleteClone(clone.id, clone.domain || clone.id));
        actions.appendChild(remove);

        actionsTd.appendChild(actions);
        tr.appendChild(actionsTd);
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
  }

  function renderCloneJob(s) {
    const job = s.clone_job || {};
    const available = s.clone_available !== false;
    const btn = $("#btn-clone");
    const status = $("#clone-status");
    const output = $("#clone-output");

    if (!available) {
      btn.disabled = true;
      status.textContent = "克隆功能不可用: " + (s.clone_error || "缺少依赖");
      status.className = "msg err";
    } else if (job.running) {
      btn.disabled = true;
      status.textContent = "克隆进行中…";
      status.className = "msg";
    } else if (job.finished) {
      btn.disabled = busy;
      status.textContent = (job.ok ? "上次克隆成功" : "上次克隆失败") + `（${job.finished}）`;
      status.className = "msg " + (job.ok ? "ok" : "err");
    } else {
      btn.disabled = busy;
      status.textContent = "";
      status.className = "msg";
    }

    if (job.output) {
      output.textContent = job.output;
      output.classList.remove("hidden");
    } else {
      output.textContent = "";
      output.classList.add("hidden");
    }
  }

  function renderCredentials(credentials) {
    const table = $("#credentials-table");
    const showPasswords = $("#show-passwords").checked;
    table.textContent = "";

    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    ["时间", "客户端", "来源", "主机", "用户名", "密码", "User-Agent"].forEach((label) => {
      const th = document.createElement("th");
      th.textContent = label;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    if (!credentials.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "empty";
      td.textContent = "暂无凭据；在目标浏览器打开钓鱼页并提交登录表单";
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      credentials.forEach((cred) => {
        const tr = document.createElement("tr");
        const ua = cred.user_agent || "";
        const source = cred.source_domain || (cred.clone_id ? cred.clone_id : "内置页面");
        const values = [
          cred.time || "",
          cred.client_ip || "",
          source,
          cred.host || "",
          cred.username || (cred.raw ? cred.raw : ""),
          cred.password || "",
          ua,
        ];
        values.forEach((value, index) => {
          const td = document.createElement("td");
          if (index === 0) td.className = "mono";
          if (index === 5) {
            td.textContent = showPasswords ? value || "—" : (value ? "••••••" : "—");
          } else if (index === 6) {
            td.textContent = truncate(value, 64);
            if (value) td.title = value;
          } else {
            td.textContent = value || "—";
          }
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
  }

  function renderStarve(state) {
    const el = $("#starve-status");
    if (state.running) {
      el.textContent = "DHCP 池耗尽进行中…";
      $("#btn-starve").disabled = true;
    } else {
      $("#btn-starve").disabled = busy;
      if (state.finished) {
        el.textContent = (state.ok ? "上次池耗尽：完成" : "上次池耗尽：失败") + `（${state.finished}）`;
      } else {
        el.textContent = "";
      }
    }
    if (state.finished && state.finished !== lastStarveFinished) {
      lastStarveFinished = state.finished;
      if (state.output) showOutput(state.output);
    }
  }

  function fillConfigForm(config) {
    CONFIG_KEYS.forEach((key) => {
      const input = $(`#config-form [name="${key}"]`);
      if (input) input.value = config[key] || "";
    });
  }

  function collectConfig() {
    const config = {};
    CONFIG_KEYS.forEach((key) => {
      const input = $(`#config-form [name="${key}"]`);
      config[key] = input ? input.value.trim() : "";
    });
    return config;
  }

  async function loadConfigForm() {
    try {
      const { data } = await api("/api/config");
      if (data.ok) {
        fillConfigForm(data.config || {});
        configLoaded = true;
      } else {
        showToast(data.error || "加载配置失败", "err");
      }
    } catch (err) {
      showToast("加载配置失败：" + err.message, "err");
    }
  }

  async function refreshStatus() {
    try {
      const { data } = await api("/api/status");
      if (!data.ok) throw new Error(data.error || "status failed");
      statusFailures = 0;
      renderStatus(data.status);
      if (activeTab === "logs" && $("#log-follow").checked) {
        refreshLogs();
      }
    } catch (err) {
      statusFailures += 1;
      $("#last-updated").textContent = "连接失败";
      if (statusFailures === 1) {
        showToast("无法连接控制台 API：" + err.message, "err");
      }
    }
  }

  async function refreshLogs() {
    const name = $("#log-select").value;
    try {
      const { data } = await api(`/api/logs?name=${encodeURIComponent(name)}&lines=300`);
      if (!data.ok) throw new Error(data.error || "logs failed");
      const view = $("#log-view");
      view.textContent = data.content || "(空)";
      if ($("#log-follow").checked) view.scrollTop = view.scrollHeight;
    } catch (err) {
      $("#log-view").textContent = "读取日志失败：" + err.message;
    }
  }

  async function saveConfig(restart) {
    if (busy) return;
    setBusy(true);
    $("#config-msg").textContent = "保存中…";
    $("#config-msg").className = "msg";
    showOutput("");
    try {
      const { data } = await api("/api/config", {
        method: "POST",
        body: JSON.stringify({ config: collectConfig(), restart: !!restart }),
      });
      if (data.ok) {
        $("#config-msg").textContent = restart ? "配置已保存并重启" : "配置已保存";
        $("#config-msg").className = "msg ok";
        showToast("配置已保存" + (restart ? "，服务正在重启" : ""), "ok");
        showOutput(data.output || "");
        configLoaded = true;
      } else {
        const errors = Array.isArray(data.errors) ? data.errors.join("\n") : (data.error || "保存失败");
        $("#config-msg").textContent = "保存失败";
        $("#config-msg").className = "msg err";
        showToast("配置未保存，请检查输入", "err");
        showOutput(errors);
      }
    } catch (err) {
      $("#config-msg").textContent = "保存失败";
      $("#config-msg").className = "msg err";
      showToast("保存失败：" + err.message, "err");
    } finally {
      setBusy(false);
      refreshStatus();
    }
  }

  async function doAction(action) {
    if (busy) return;
    const labels = {
      stop: "确定停止 DHCP/DNS 和钓鱼 Web 吗？",
      restart: "确定重启服务吗？",
      starve: "将耗尽 VMware NAT 的 DHCP 地址池，可能影响同网段其他虚拟机。继续吗？",
    };
    if (labels[action] && !window.confirm(labels[action])) return;

    setBusy(true);
    showOutput("");
    if (action === "starve") {
      $("#btn-starve").disabled = true;
      $("#starve-status").textContent = "正在启动池耗尽…";
    }
    try {
      const { data } = await api("/api/action", {
        method: "POST",
        body: JSON.stringify({ action }),
      });
      if (data.ok) {
        showToast({ start: "服务已启动", stop: "服务已停止", restart: "服务已重启", starve: "已开始耗尽地址池", clear_credentials: "凭据日志已清空" }[action] || "操作完成", "ok");
        if (action !== "starve" || data.output) showOutput(data.output || "");
      } else {
        showToast(data.error || "操作失败", "err");
        showOutput(data.output || data.error || "操作失败");
      }
    } catch (err) {
      showToast("操作失败：" + err.message, "err");
    } finally {
      if (action !== "starve") setBusy(false);
      else setBusy(false);
      refreshStatus();
    }
  }

  async function doClone() {
    if (busy) return;
    const url = $("#clone-url").value.trim();
    if (!url) {
      showToast("请输入域名或 URL", "err");
      $("#clone-url").focus();
      return;
    }
    const keepScripts = $("#clone-keep-scripts").checked;
    setBusy(true);
    showOutput("");
    $("#clone-status").textContent = "正在启动克隆…";
    $("#clone-status").className = "msg";
    try {
      const { data } = await api("/api/clone", {
        method: "POST",
        body: JSON.stringify({ url, keep_scripts: keepScripts }),
      });
      if (data.ok) {
        showToast("克隆任务已开始", "ok");
        if (data.output) showOutput(data.output);
        $("#clone-status").textContent = "克隆进行中…";
      } else {
        showToast(data.error || "启动克隆失败", "err");
        showOutput(data.output || data.error || "");
        $("#clone-status").textContent = data.error || "启动克隆失败";
        $("#clone-status").className = "msg err";
      }
    } catch (err) {
      showToast("启动克隆失败：" + err.message, "err");
    } finally {
      setBusy(false);
      refreshStatus();
    }
  }

  async function cloneAction(path, body, successMessage) {
    if (busy) return;
    setBusy(true);
    try {
      const { data } = await api(path, {
        method: "POST",
        body: JSON.stringify(body || {}),
      });
      if (data.ok) {
        showToast(data.output || successMessage, "ok");
        if (data.output) showOutput(data.output);
      } else {
        showToast(data.error || "操作失败", "err");
        showOutput(data.output || data.error || "操作失败");
      }
    } catch (err) {
      showToast("操作失败：" + err.message, "err");
    } finally {
      setBusy(false);
      refreshStatus();
    }
  }

  function activateClone(id) {
    cloneAction("/api/clone/activate", { id }, "已启用克隆");
  }

  function deactivateClone() {
    cloneAction("/api/clone/deactivate", {}, "已恢复内置页面");
  }

  function deleteClone(id, label) {
    if (!window.confirm(`确定删除克隆 ${label} 吗？`)) return;
    cloneAction("/api/clone/delete", { id }, "已删除克隆");
  }

  function setActiveTab(tab) {
    activeTab = tab;
    $$("#tabs .tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    $$(".panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === "panel-" + tab);
    });
    if (tab === "logs") refreshLogs();
  }

  function bind() {
    $$("#tabs .tab").forEach((btn) => {
      btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
    });

    $("#btn-start").addEventListener("click", () => doAction("start"));
    $("#btn-stop").addEventListener("click", () => doAction("stop"));
    $("#btn-restart").addEventListener("click", () => doAction("restart"));
    $("#btn-starve").addEventListener("click", () => doAction("starve"));
    $("#btn-save").addEventListener("click", () => saveConfig(false));
    $("#btn-save-restart").addEventListener("click", () => saveConfig(true));
    $("#btn-reload-config").addEventListener("click", loadConfigForm);
    $("#btn-clear-creds").addEventListener("click", () => doAction("clear_credentials"));
    $("#btn-clone").addEventListener("click", doClone);
    $("#btn-clone-deactivate").addEventListener("click", deactivateClone);
    $("#clone-url").addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        doClone();
      }
    });
    $("#show-passwords").addEventListener("change", () => {
      if (lastStatus) renderCredentials(lastStatus.credentials || []);
    });

    $("#log-select").addEventListener("change", refreshLogs);
    $("#log-follow").addEventListener("change", () => {
      if ($("#log-follow").checked) refreshLogs();
    });
    $("#btn-log-refresh").addEventListener("click", refreshLogs);
  }

  bind();
  loadConfigForm();
  refreshStatus();
  setInterval(refreshStatus, 2000);

  const initialTab = new URLSearchParams(window.location.search).get("tab");
  const allowedTabs = ["dashboard", "config", "clones", "leases", "credentials", "logs"];
  if (initialTab && allowedTabs.includes(initialTab)) {
    setActiveTab(initialTab);
  }
})();
