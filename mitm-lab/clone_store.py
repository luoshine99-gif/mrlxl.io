#!/usr/bin/env python3
"""
克隆站点的存储与激活状态管理（纯标准库）。

目录结构：
  clones/<domain-slug>/<timestamp>/index.html
  clones/<domain-slug>/<timestamp>/assets/...
  clones/<domain-slug>/<timestamp>/meta.json
  run/active_clone.json

phish_server.py / webui.py / cloner.py 共用本模块。
"""
import json
import os
import re
import shutil
import urllib.parse

LAB_DIR = os.path.dirname(os.path.abspath(__file__))
CLONES_DIR = os.path.join(LAB_DIR, "clones")
ACTIVE_FILE = os.path.join(LAB_DIR, "run", "active_clone.json")
META_NAME = "meta.json"


def ensure_dirs():
    os.makedirs(CLONES_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(ACTIVE_FILE), exist_ok=True)


def slugify(text):
    text = re.sub(r"[^A-Za-z0-9._-]+", "_", text or "")
    text = text.strip("._-")
    return text[:64] or "site"


def _scan_clones():
    ensure_dirs()
    items = []
    for root, dirs, files in os.walk(CLONES_DIR):
        if META_NAME not in files:
            continue
        try:
            with open(os.path.join(root, META_NAME), "r", encoding="utf-8") as f:
                meta = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        rel = os.path.relpath(root, CLONES_DIR).replace(os.sep, "/")
        meta["path"] = meta.get("path") or rel
        meta.setdefault("id", rel.replace("/", "_"))
        meta.setdefault("domain", "")
        meta.setdefault("title", "")
        meta.setdefault("created", "")
        meta.setdefault("source_url", "")
        meta.setdefault("files", 0)
        meta.setdefault("bytes", 0)
        items.append(meta)
        dirs[:] = []
    items.sort(key=lambda item: item.get("created") or "", reverse=True)
    return items


def _active_id():
    try:
        with open(ACTIVE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("id") or ""
    except (OSError, json.JSONDecodeError):
        return ""


def list_clones():
    items = _scan_clones()
    active_id = _active_id()
    for item in items:
        item["active"] = item.get("id") == active_id
    return items


def get_clone(clone_id):
    if not clone_id:
        return None
    for item in _scan_clones():
        if item.get("id") == clone_id:
            return item
    return None


def get_clone_dir(meta):
    if not meta or not meta.get("path"):
        return None
    root = os.path.realpath(CLONES_DIR)
    target = os.path.realpath(os.path.join(CLONES_DIR, meta["path"]))
    if target != root and target.startswith(root + os.sep) and os.path.isdir(target):
        return target
    return None


def get_active_clone():
    try:
        with open(ACTIVE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    path = data.get("path")
    if not path:
        return None
    root = os.path.realpath(CLONES_DIR)
    target = os.path.realpath(os.path.join(CLONES_DIR, path))
    if not (target == root or target.startswith(root + os.sep)) or not os.path.isdir(target):
        return None

    meta = dict(data)
    meta_path = os.path.join(target, META_NAME)
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                disk_meta = json.load(f)
            disk_meta.update({key: value for key, value in data.items() if value is not None})
            meta = disk_meta
        except (OSError, json.JSONDecodeError):
            pass
    meta["path"] = path
    meta["active"] = True
    return meta


def get_active_dir():
    meta = get_active_clone()
    return get_clone_dir(meta) if meta else None


def set_active_clone(clone_id):
    meta = get_clone(clone_id)
    if not meta:
        raise ValueError("克隆不存在")
    ensure_dirs()
    data = {
        key: meta.get(key)
        for key in ("id", "domain", "title", "created", "source_url", "path")
    }
    tmp = ACTIVE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, ACTIVE_FILE)
    return data


def deactivate():
    ensure_dirs()
    with open(ACTIVE_FILE, "w", encoding="utf-8") as f:
        json.dump({}, f)
    return True


def delete_clone(clone_id):
    meta = get_clone(clone_id)
    if not meta:
        raise ValueError("克隆不存在")
    if _active_id() == clone_id:
        deactivate()
    target = get_clone_dir(meta)
    if not target:
        raise ValueError("克隆路径不合法")
    shutil.rmtree(target)
    parent = os.path.dirname(target)
    try:
        os.rmdir(parent)
    except OSError:
        pass
    return True


def safe_join(root, rel):
    """把相对路径安全地拼到 root 下，阻止 ../ 穿越。"""
    root = os.path.realpath(root)
    rel = (rel or "").split("?", 1)[0]
    rel = urllib.parse.unquote(rel).lstrip("/")
    target = os.path.realpath(os.path.join(root, rel))
    if target == root or target.startswith(root + os.sep):
        return target
    return None
