#!/usr/bin/env python3
"""
DHCP / DNS MITM 实验 Web 控制台。

- 仅使用 Python 标准库，无第三方依赖
- 默认绑定 127.0.0.1:8080，使用 token 登录
- 调用 lab.sh / setup.sh / teardown.sh 管理 dnsmasq 和钓鱼 Web
- 提供配置编辑、状态、租约、凭据、日志、DHCP 池耗尽等 API

建议通过 ./start.sh 启动（会自动处理 sudo 和服务启动）。
"""
import argparse
import datetime
import hmac
import html
import http.server
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse

import clone_store

try:
    import cloner
    CLONER_AVAILABLE = True
    CLONER_ERROR = ""
except Exception as exc:  # requests / beautifulsoup4 缺失时仍可运行其余功能
    cloner = None
    CLONER_AVAILABLE = False
    CLONER_ERROR = str(exc)

LAB_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(LAB_DIR, "web")
LOGS_DIR = os.path.join(LAB_DIR, "logs")
RUN_DIR = os.path.join(LAB_DIR, "run")
CONFIG_FILE = os.environ.get("LAB_CONF", os.path.join(LAB_DIR, "lab.conf"))
TOKEN_FILE = os.path.join(RUN_DIR, "gui.token")
CRED_FILE = os.path.join(LOGS_DIR, "credentials.log")
LAB_SH = os.path.join(LAB_DIR, "lab.sh")

LOG_FILES = {
    "dnsmasq": os.path.join(LOGS_DIR, "dnsmasq.log"),
    "access": os.path.join(LOGS_DIR, "access.log"),
    "server": os.path.join(LOGS_DIR, "server.log"),
    "web": os.path.join(LOGS_DIR, "web.log"),
}

CONFIG_KEYS = [
    "IFACE",
    "TARGET_MAC",
    "TARGET_IP",
    "DHCP_GATEWAY",
    "POOL_START",
    "POOL_END",
    "PHISH_DOMAIN",
    "EXTRA_SPOOF_DOMAINS",
    "UPSTREAM_DNS_1",
    "UPSTREAM_DNS_2",
    "KALI_USER",
]

DEFAULT_CONFIG = {
    "IFACE": "",
    "TARGET_MAC": "00:0c:29:fd:4e:8f",
    "TARGET_IP": "192.168.80.60",
    "DHCP_GATEWAY": "",
    "POOL_START": "192.168.80.60",
    "POOL_END": "192.168.80.99",
    "PHISH_DOMAIN": "baidu.com",
    "EXTRA_SPOOF_DOMAINS": "shifen.com",
    "UPSTREAM_DNS_1": "114.114.114.114",
    "UPSTREAM_DNS_2": "223.5.5.5",
    "KALI_USER": "kali",
}

MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

TOKEN = secrets.token_urlsafe(24)
WEB_BIND = "127.0.0.1"
WEB_PORT = 8080

ACTION_LOCK = threading.Lock()
STARVE_STATE = {
    "running": False,
    "ok": None,
    "output": "",
    "started": None,
    "finished": None,
}
CLONE_STATE = {
    "running": False,
    "ok": None,
    "output": "",
    "started": None,
    "finished": None,
    "id": None,
}


def now_iso():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def clean_text(value):
    """去掉可能破坏前端展示/JSON 的控制字符（保留制表、换行、回车）。"""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(value))


def ensure_dirs():
    for path in (LOGS_DIR, RUN_DIR, WEB_DIR):
        os.makedirs(path, exist_ok=True)
    clone_store.ensure_dirs()


def load_token():
    global TOKEN
    ensure_dirs()
    try:
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            token = f.read().strip()
        if token:
            TOKEN = token
            return
    except OSError:
        pass
    TOKEN = secrets.token_urlsafe(24)
    with open(TOKEN_FILE, "w", encoding="utf-8") as f:
        f.write(TOKEN + "\n")
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except OSError:
        pass


def read_config_raw():
    data = {}
    if not os.path.isfile(CONFIG_FILE):
        return data
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if re.match(r"^[A-Z_][A-Z0-9_]*$", key):
                    data[key] = value
    except OSError:
        pass
    return data


def merged_config(raw=None):
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(raw if raw is not None else read_config_raw())
    return cfg


def _valid_ipv4(value):
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def _iface_network(iface):
    if not iface:
        return None
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", iface],
            capture_output=True, text=True, timeout=3,
        ).stdout
        match = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", out)
        if not match:
            return None
        return ipaddress.ip_interface(match.group(1)).network
    except Exception:
        return None


def validate_config(payload):
    cfg = {}
    for key in CONFIG_KEYS:
        value = payload.get(key, "")
        if value is None:
            value = ""
        cfg[key] = str(value).strip()

    errors = []

    if cfg["IFACE"] and not IFACE_RE.match(cfg["IFACE"]):
        errors.append("IFACE 格式不合法")

    if not MAC_RE.match(cfg["TARGET_MAC"]):
        errors.append("TARGET_MAC 必须是 aa:bb:cc:dd:ee:ff 格式")

    if not _valid_ipv4(cfg["TARGET_IP"]):
        errors.append("TARGET_IP 必须是 IPv4 地址")

    if cfg["DHCP_GATEWAY"] and not _valid_ipv4(cfg["DHCP_GATEWAY"]):
        errors.append("DHCP_GATEWAY 必须是 IPv4，或留空（默认 Kali）")

    if not _valid_ipv4(cfg["POOL_START"]):
        errors.append("POOL_START 必须是 IPv4")
    if not _valid_ipv4(cfg["POOL_END"]):
        errors.append("POOL_END 必须是 IPv4")
    if _valid_ipv4(cfg["POOL_START"]) and _valid_ipv4(cfg["POOL_END"]):
        if ipaddress.ip_address(cfg["POOL_START"]) > ipaddress.ip_address(cfg["POOL_END"]):
            errors.append("POOL_START 不能大于 POOL_END")

    if not DOMAIN_RE.match(cfg["PHISH_DOMAIN"]):
        errors.append("PHISH_DOMAIN 不是合法域名")

    for domain in cfg["EXTRA_SPOOF_DOMAINS"].split():
        if not DOMAIN_RE.match(domain):
            errors.append(f"额外劫持域不合法: {domain}")

    for key in ("UPSTREAM_DNS_1", "UPSTREAM_DNS_2"):
        if cfg[key] and not _valid_ipv4(cfg[key]):
            errors.append(f"{key} 必须是 IPv4")

    if cfg["KALI_USER"] and not USER_RE.match(cfg["KALI_USER"]):
        errors.append("KALI_USER 不是合法用户名")

    net = _iface_network(cfg["IFACE"])
    if net is not None:
        for key in ("TARGET_IP", "POOL_START", "POOL_END"):
            if _valid_ipv4(cfg[key]) and ipaddress.ip_address(cfg[key]) not in net:
                errors.append(f"{key} 不在 {net} 网段内")
        if cfg["DHCP_GATEWAY"] and _valid_ipv4(cfg["DHCP_GATEWAY"]):
            if ipaddress.ip_address(cfg["DHCP_GATEWAY"]) not in net:
                errors.append("DHCP_GATEWAY 不在接口网段内")

    return cfg, errors


def _config_owner():
    if os.path.exists(CONFIG_FILE):
        st = os.stat(CONFIG_FILE)
        return st.st_uid, st.st_gid
    try:
        return int(os.environ.get("SUDO_UID", "0")), int(os.environ.get("SUDO_GID", "0"))
    except ValueError:
        return 0, 0


def write_config(cfg):
    ensure_dirs()
    raw = read_config_raw()
    merged = dict(raw)
    # 已知键全部以 GUI 的值为准，包括空值；空值会写成 KEY= 以显式表达“清空”
    for key in CONFIG_KEYS:
        if key in cfg:
            merged[key] = cfg[key]
    for key in CONFIG_KEYS:
        merged.setdefault(key, "")

    ordered = []
    for key in CONFIG_KEYS:
        if key in merged:
            ordered.append(key)
    for key in sorted(merged):
        if key not in ordered:
            ordered.append(key)

    lines = [
        "# DHCP + DNS MITM 实验配置",
        f"# 由 Web 控制台更新于 {now_iso()}",
        "# 修改后需重启服务生效；留空的 DHCP_GATEWAY 表示使用 Kali 作为网关",
        "",
    ]
    for key in ordered:
        value = merged.get(key, "")
        if value == "":
            if key in CONFIG_KEYS:
                # 显式空值：lab.sh 会 source 为空字符串
                lines.append(f"{key}=")
            else:
                lines.append(f"# {key}=")
        else:
            lines.append(f"{key}={value}")

    uid, gid = _config_owner()
    tmp = CONFIG_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    try:
        os.chown(tmp, uid, gid)
    except OSError:
        pass
    try:
        os.chmod(tmp, 0o644)
    except OSError:
        pass
    if os.path.exists(CONFIG_FILE):
        try:
            shutil.copy2(CONFIG_FILE, CONFIG_FILE + ".bak")
        except OSError:
            pass
    os.replace(tmp, CONFIG_FILE)


def tail_file(path, lines):
    if not path or not os.path.isfile(path):
        return "(文件不存在)"
    lines = max(10, min(500, int(lines)))
    try:
        result = subprocess.run(
            ["tail", "-n", str(lines), path],
            capture_output=True, text=True, timeout=5,
        )
        return result.stdout
    except Exception as exc:
        return f"(读取失败: {exc})"


def read_leases():
    path = os.path.join(LOGS_DIR, "dnsmasq.leases")
    leases = []
    if not os.path.isfile(path):
        return leases
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                try:
                    expires = int(parts[0])
                except ValueError:
                    expires = 0
                remaining = max(0, expires - int(time.time())) if expires else 0
                leases.append({
                    "expires": expires,
                    "remaining": remaining,
                    "mac": parts[1],
                    "ip": parts[2],
                    "hostname": parts[3] if len(parts) > 3 and parts[3] != "*" else "",
                })
    except OSError:
        pass
    return leases


def read_credentials(limit=50):
    items = []
    if not os.path.isfile(CRED_FILE):
        return items
    try:
        with open(CRED_FILE, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    items.append({"raw": line})
    except OSError:
        pass
    return items[-limit:][::-1]


def pgrep(pattern):
    try:
        result = subprocess.run(
            ["pgrep", "-f", pattern],
            capture_output=True, text=True, timeout=3,
        )
        return [int(x) for x in result.stdout.split() if x.isdigit()]
    except Exception:
        return []


def get_iface_ip(iface):
    if not iface:
        return ""
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", iface],
            capture_output=True, text=True, timeout=3,
        ).stdout
        match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", out)
        return match.group(1) if match else ""
    except Exception:
        return ""


def default_iface():
    try:
        out = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True, text=True, timeout=3,
        ).stdout
        match = re.search(r"\bdev\s+(\S+)", out)
        return match.group(1) if match else ""
    except Exception:
        return ""


def listening_ports():
    try:
        out = subprocess.run(
            ["ss", "-tuln"], capture_output=True, text=True, timeout=3,
        ).stdout
    except Exception:
        out = ""
    result = {}
    for port in (53, 67, 80, 443, WEB_PORT):
        result[str(port)] = re.search(rf":{port}\b", out) is not None
    return result


def build_status():
    raw = read_config_raw()
    cfg = merged_config(raw)
    iface = cfg.get("IFACE") or default_iface()
    kali_ip = cfg.get("KALI_IP") or get_iface_ip(iface)
    leases = read_leases()
    target_lease = None
    for lease in leases:
        if lease["mac"].lower() == cfg.get("TARGET_MAC", "").lower():
            target_lease = lease
            break

    try:
        neigh = subprocess.run(
            ["ip", "neigh", "show"], capture_output=True, text=True, timeout=3,
        ).stdout
    except Exception:
        neigh = ""
    arp_lines = [
        line for line in neigh.splitlines()
        if cfg.get("TARGET_IP") and cfg["TARGET_IP"] in line
        or cfg.get("TARGET_MAC") and cfg["TARGET_MAC"].lower() in line.lower()
    ]

    gateway = cfg.get("DHCP_GATEWAY", "")
    if gateway and gateway != kali_ip:
        gateway_mode = "dns-only"
    else:
        gateway_mode = "full"

    starve_state = dict(STARVE_STATE)
    starve_state["output"] = clean_text(starve_state.get("output", ""))
    clone_state = dict(CLONE_STATE)
    clone_state["output"] = clean_text(clone_state.get("output", ""))

    return {
        "time": now_iso(),
        "config": cfg,
        "iface": iface,
        "kali_ip": kali_ip,
        "gateway_mode": gateway_mode,
        "services": {
            "dnsmasq": bool(pgrep(f"dnsmasq --conf-file={LAB_DIR}/run/dnsmasq.conf")),
            "phish": bool(pgrep(os.path.join(LAB_DIR, "phish_server.py"))),
            "web": True,
        },
        "ports": listening_ports(),
        "leases": leases,
        "target_lease": target_lease,
        "target_arp": "\n".join(arp_lines),
        "credentials": read_credentials(),
        "starve": starve_state,
        "clones": clone_store.list_clones(),
        "active_clone": clone_store.get_active_clone(),
        "clone_job": clone_state,
        "clone_available": CLONER_AVAILABLE,
        "clone_error": CLONER_ERROR,
    }


def run_script(script, args, timeout=90):
    cmd = [os.path.join(LAB_DIR, script)] + list(args)
    env = os.environ.copy()
    env["PATH"] = (
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:"
        + env.get("PATH", "")
    )
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            cwd=LAB_DIR, env=env,
        )
        output = (result.stdout or "") + (result.stderr or "")
        return {
            "ok": result.returncode == 0,
            "code": result.returncode,
            "output": output.strip(),
        }
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or "") + (exc.stderr or "")
        return {"ok": False, "code": -1, "output": f"操作超时\n{output}".strip()}
    except Exception as exc:
        return {"ok": False, "code": -1, "output": str(exc)}


def _begin_action():
    if STARVE_STATE["running"]:
        return False, "DHCP 池耗尽正在进行，请等待完成"
    if not ACTION_LOCK.acquire(blocking=False):
        return False, "另一个操作正在进行，请稍候"
    return True, ""


def _end_action():
    try:
        ACTION_LOCK.release()
    except RuntimeError:
        pass


def action_start():
    ok, err = _begin_action()
    if not ok:
        return {"ok": False, "error": err, "output": ""}
    try:
        return run_script("lab.sh", ["setup"], timeout=90)
    finally:
        _end_action()


def action_stop():
    ok, err = _begin_action()
    if not ok:
        return {"ok": False, "error": err, "output": ""}
    try:
        return run_script("lab.sh", ["teardown"], timeout=90)
    finally:
        _end_action()


def action_restart():
    ok, err = _begin_action()
    if not ok:
        return {"ok": False, "error": err, "output": ""}
    try:
        stop_res = run_script("lab.sh", ["teardown"], timeout=90)
        start_res = run_script("lab.sh", ["setup"], timeout=90)
        return {
            "ok": stop_res["ok"] and start_res["ok"],
            "code": 0 if stop_res["ok"] and start_res["ok"] else 1,
            "output": (
                "===== 停止 =====\n" + stop_res["output"]
                + "\n\n===== 启动 =====\n" + start_res["output"]
            ).strip(),
        }
    finally:
        _end_action()


def action_starve():
    if STARVE_STATE["running"]:
        return {"ok": False, "error": "DHCP 池耗尽已经在运行", "output": ""}
    if not ACTION_LOCK.acquire(blocking=False):
        return {"ok": False, "error": "另一个操作正在进行，请稍候", "output": ""}
    ACTION_LOCK.release()

    STARVE_STATE.update({
        "running": True,
        "ok": None,
        "output": "正在发送 DHCP DISCOVER/REQUEST，通常需要 20-60 秒...\n",
        "started": now_iso(),
        "finished": None,
    })

    def worker():
        result = run_script("lab.sh", ["starve"], timeout=240)
        STARVE_STATE.update({
            "running": False,
            "ok": result["ok"],
            "output": result["output"],
            "finished": now_iso(),
        })

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    return {"ok": True, "output": "已开始 DHCP 池耗尽，请稍候查看结果。"}


def _clone_append(text):
    CLONE_STATE["output"] = (CLONE_STATE["output"] + text)[-20000:]


def action_clone_start(url, keep_scripts=False):
    if not CLONER_AVAILABLE:
        return {
            "ok": False,
            "error": f"克隆功能不可用: {CLONER_ERROR}",
            "output": "请安装依赖: sudo apt install python3-requests python3-bs4",
        }
    if CLONE_STATE["running"]:
        return {"ok": False, "error": "已有克隆任务在运行", "output": ""}
    try:
        normalized = cloner.normalize_url(url)
    except Exception as exc:
        return {"ok": False, "error": str(exc), "output": str(exc)}

    CLONE_STATE.update({
        "running": True,
        "ok": None,
        "output": f"[clone] 开始克隆 {normalized}\n",
        "started": now_iso(),
        "finished": None,
        "id": None,
    })

    def progress(line):
        _clone_append(str(line) + "\n")

    def worker():
        try:
            meta = cloner.clone_site(normalized, keep_scripts=bool(keep_scripts), progress=progress)
            CLONE_STATE.update({
                "running": False,
                "ok": True,
                "id": meta.get("id"),
                "finished": now_iso(),
            })
            _clone_append(f"\n[clone] 完成: {meta.get('id')}\n")
        except Exception as exc:
            CLONE_STATE.update({
                "running": False,
                "ok": False,
                "finished": now_iso(),
            })
            _clone_append(f"\n[clone] 失败: {exc}\n")

    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True, "output": "克隆任务已开始，请稍候查看进度。"}


def action_clone_activate(clone_id):
    try:
        data = clone_store.set_active_clone(str(clone_id))
        return {
            "ok": True,
            "output": f"已启用克隆: {data.get('domain') or clone_id}",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc), "output": str(exc)}


def action_clone_deactivate():
    try:
        clone_store.deactivate()
        return {"ok": True, "output": "已停用克隆，恢复内置钓鱼页。"}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "output": str(exc)}


def action_clone_delete(clone_id):
    try:
        clone_store.delete_clone(str(clone_id))
        return {"ok": True, "output": f"已删除克隆: {clone_id}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "output": str(exc)}


def action_clear_credentials():
    try:
        with open(CRED_FILE, "w", encoding="utf-8"):
            pass
        return {"ok": True, "output": "凭据日志已清空。"}
    except OSError as exc:
        return {"ok": False, "output": f"清空失败: {exc}"}


def save_config_payload(payload, restart=False):
    cfg, errors = validate_config(payload)
    if errors:
        return {"ok": False, "errors": errors, "output": "\n".join(errors)}
    try:
        write_config(cfg)
    except OSError as exc:
        return {"ok": False, "errors": [str(exc)], "output": f"写入配置失败: {exc}"}
    output = "配置已保存。"
    ok = True
    if restart:
        result = action_restart()
        output += "\n\n" + result.get("output", "")
        ok = result.get("ok", False)
    return {"ok": ok, "output": output, "config": cfg}


LOGIN_HTML = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>登录 - DHCP / DNS MITM Lab</title>
<link rel="stylesheet" href="/style.css">
</head><body class="login-body">
<div class="login-card">
  <div class="login-logo">◈</div>
  <h1>DHCP / DNS MITM Lab</h1>
  <p class="muted">请输入启动时终端打印的访问令牌</p>
  {error}
  <form method="post" action="/login">
    <input type="password" name="token" placeholder="Access token" autofocus autocomplete="off">
    <button type="submit" class="btn primary">进入控制台</button>
  </form>
  <p class="login-tip">令牌保存在 <code>run/gui.token</code>，可用 <code>sudo cat run/gui.token</code> 查看</p>
</div>
</body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "MitmLabUI/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        message = fmt % args
        print(f"{now_iso()} {self.client_address[0]} {message}", file=sys.stderr)

    def _send_bytes(self, code, body, content_type, extra_headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_json(self, obj, code=200, extra_headers=None):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send_bytes(code, data, "application/json; charset=utf-8", extra_headers)

    def _redirect(self, location, extra_headers=None):
        headers = {"Location": location}
        headers.update(extra_headers or {})
        self._send_bytes(302, b"", "text/plain; charset=utf-8", headers)

    def _cookie_token(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            part = part.strip()
            if "=" in part:
                key, value = part.split("=", 1)
                if key == "lab_token":
                    return value
        return ""

    def _authed(self):
        return hmac.compare_digest(self._cookie_token(), TOKEN)

    def _require_auth(self, api=True):
        if self._authed():
            return True
        if api:
            self._send_json({"ok": False, "error": "unauthorized"}, 401)
        else:
            self._redirect("/login")
        return False

    def _serve_file(self, name, content_type):
        path = os.path.join(WEB_DIR, name)
        if not os.path.isfile(path):
            self._send_bytes(404, "not found", "text/plain; charset=utf-8")
            return
        with open(path, "rb") as f:
            body = f.read()
        self._send_bytes(200, body, content_type)

    def _serve_login(self, error=""):
        err_html = f'<p class="login-error">{html.escape(error)}</p>' if error else ""
        self._send_bytes(
            200,
            LOGIN_HTML.replace("{error}", err_html),
            "text/html; charset=utf-8",
        )

    def _parse_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

    def _send_abs_file(self, path):
        try:
            with open(path, "rb") as f:
                body = f.read()
        except OSError:
            self._send_bytes(404, "not found", "text/plain; charset=utf-8")
            return
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in (
            "application/javascript", "application/json", "application/xml"
        ):
            ctype += "; charset=utf-8"
        self._send_bytes(200, body, ctype)

    def _serve_clone_preview(self, path):
        rest = path[len("/preview/"):]
        clone_id, _, sub = rest.partition("/")
        meta = clone_store.get_clone(urllib.parse.unquote(clone_id))
        clone_dir = clone_store.get_clone_dir(meta) if meta else None
        if not clone_dir:
            self._send_bytes(404, "clone not found", "text/plain; charset=utf-8")
            return
        if not sub or sub.endswith("/"):
            sub += "index.html"
        target = clone_store.safe_join(clone_dir, urllib.parse.unquote(sub))
        if target and os.path.isfile(target):
            self._send_abs_file(target)
            return
        if not os.path.splitext(sub)[1]:
            index = os.path.join(clone_dir, "index.html")
            if os.path.isfile(index):
                self._send_abs_file(index)
                return
        self._send_bytes(404, "not found", "text/plain; charset=utf-8")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/healthz":
            self._send_bytes(200, "ok", "text/plain; charset=utf-8")
            return

        if path == "/login":
            if self._authed():
                self._redirect("/")
            else:
                self._serve_login("令牌无效，请重新输入。" if query.get("error") else "")
            return

        if path == "/logout":
            self._redirect(
                "/login",
                {"Set-Cookie": "lab_token=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"},
            )
            return

        if path in ("/", "/index.html"):
            token = query.get("token", [""])[0]
            if token and hmac.compare_digest(token, TOKEN):
                tab = query.get("tab", [""])[0]
                target = "/"
                if tab and re.match(r"^[a-z]+$", tab):
                    target = "/?tab=" + urllib.parse.quote(tab)
                self._redirect(
                    target,
                    {"Set-Cookie": f"lab_token={TOKEN}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400"},
                )
                return
            if not self._authed():
                self._redirect("/login")
                return
            self._serve_file("index.html", "text/html; charset=utf-8")
            return

        if path == "/style.css":
            self._serve_file("style.css", "text/css; charset=utf-8")
            return
        if path == "/app.js":
            self._serve_file("app.js", "application/javascript; charset=utf-8")
            return
        if path == "/favicon.ico":
            self._send_bytes(204, b"", "image/x-icon")
            return

        if path.startswith("/preview/"):
            if not self._require_auth(api=False):
                return
            self._serve_clone_preview(path)
            return

        if path == "/api/status":
            if not self._require_auth():
                return
            self._send_json({"ok": True, "status": build_status()})
            return

        if path == "/api/config":
            if not self._require_auth():
                return
            self._send_json({"ok": True, "config": merged_config()})
            return

        if path == "/api/logs":
            if not self._require_auth():
                return
            name = query.get("name", ["dnsmasq"])[0]
            try:
                lines = int(query.get("lines", ["200"])[0])
            except ValueError:
                lines = 200
            if name not in LOG_FILES:
                self._send_json({"ok": False, "error": "未知日志"}, 400)
                return
            self._send_json({
                "ok": True,
                "name": name,
                "content": tail_file(LOG_FILES[name], lines),
            })
            return

        self._send_bytes(404, "not found", "text/plain; charset=utf-8")

    def do_HEAD(self):
        if self.path == "/healthz":
            self._send_bytes(200, b"", "text/plain; charset=utf-8")
        else:
            self._send_bytes(405, b"", "text/plain; charset=utf-8")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/login":
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length > 0 else b""
            form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
            token = form.get("token", [""])[0].strip()
            if hmac.compare_digest(token, TOKEN):
                self._redirect(
                    "/",
                    {"Set-Cookie": f"lab_token={TOKEN}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400"},
                )
            else:
                self._serve_login("令牌无效，请重新输入。")
            return

        if not self._require_auth():
            return

        payload = self._parse_json()
        if payload is None:
            self._send_json({"ok": False, "error": "无效的 JSON"}, 400)
            return

        if path == "/api/config":
            config = payload.get("config", payload)
            if not isinstance(config, dict):
                self._send_json({"ok": False, "error": "config 必须是对象"}, 400)
                return
            result = save_config_payload(config, bool(payload.get("restart", False)))
            self._send_json(result, 200 if result.get("ok") else 400)
            return

        if path == "/api/clone":
            result = action_clone_start(
                str(payload.get("url", "")).strip(),
                bool(payload.get("keep_scripts", False)),
            )
            self._send_json(result, 200 if result.get("ok") else 409)
            return

        if path == "/api/clone/activate":
            result = action_clone_activate(str(payload.get("id", "")))
            self._send_json(result, 200 if result.get("ok") else 400)
            return

        if path == "/api/clone/deactivate":
            result = action_clone_deactivate()
            self._send_json(result, 200 if result.get("ok") else 400)
            return

        if path == "/api/clone/delete":
            result = action_clone_delete(str(payload.get("id", "")))
            self._send_json(result, 200 if result.get("ok") else 400)
            return

        if path == "/api/action":
            action = str(payload.get("action", "")).strip()
            if action == "start":
                result = action_start()
            elif action == "stop":
                result = action_stop()
            elif action == "restart":
                result = action_restart()
            elif action == "starve":
                result = action_starve()
            elif action == "clear_credentials":
                result = action_clear_credentials()
            else:
                self._send_json({"ok": False, "error": "未知操作"}, 400)
                return
            self._send_json(result, 200 if result.get("ok") else 409)
            return

        self._send_json({"ok": False, "error": "not found"}, 404)


class Server(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    global WEB_BIND, WEB_PORT
    parser = argparse.ArgumentParser(description="DHCP / DNS MITM Web 控制台")
    parser.add_argument("--bind", default=os.environ.get("WEB_BIND", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("WEB_PORT", "8080")))
    args = parser.parse_args()
    WEB_BIND = args.bind
    WEB_PORT = args.port

    ensure_dirs()
    load_token()

    server = Server((WEB_BIND, WEB_PORT), Handler)
    print(f"[+] Web 控制台: http://{WEB_BIND}:{WEB_PORT}/?token={TOKEN}", flush=True)
    if WEB_BIND not in ("127.0.0.1", "localhost", "::1"):
        print("[!] 警告: 控制台绑定在非回环地址，请确保只在可信实验网络中使用", flush=True)
    print("[+] 提示: 令牌保存在 run/gui.token；删除该文件可轮换令牌", flush=True)
    if CLONER_AVAILABLE:
        print("[+] 站点克隆功能: 可用", flush=True)
    else:
        print(f"[!] 站点克隆功能不可用: {CLONER_ERROR}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] 停止 Web 控制台", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
