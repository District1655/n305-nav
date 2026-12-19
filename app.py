#!/usr/bin/env python3
"""N305 Debian 导航页后端：系统状态 + 服务清单（可编辑）+ 内网服务扫描"""
import os
import re
import json
import time
import ssl
import socket
import hashlib
import ipaddress
import psutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
from flask import Flask, jsonify, send_file, request

app = Flask(__name__, static_folder="static")

SERVICES_FILE = "/app/data/services.json"      # 可写（挂载卷），前端可编辑
SERVICES_DEFAULT = "/app/services.json"        # 镜像内置默认模板

# 扫描默认网段与常见 Web 端口
SCAN_CIDR = os.environ.get("SCAN_CIDR", "192.168.1.0/24")
SCAN_PORTS = [int(p) for p in os.environ.get(
    "SCAN_PORTS",
    "80,443,3000,5000,5001,5678,7860,8000,8006,8080,8081,8088,8096,8123,8443,"
    "8888,8899,9000,9001,9090,11434,21114,32400,5244,53000,54131,56601,58013,58081"
).split(",") if p.strip().isdigit()]
SCAN_COLORS = ["#3b82f6", "#22c55e", "#f59e0b", "#ef4444", "#8b5cf6", "#06b6d4", "#10b981", "#0ea5e9"]

# ---------- 系统状态 ----------
@app.route("/api/system")
def api_system():
    boot = psutil.boot_time()
    load1, load5, load15 = os.getloadavg()
    return jsonify({
        "hostname": os.uname().nodename,
        "uptime": int(time.time() - boot),
        "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "cpu": psutil.cpu_percent(interval=1),
        "cpu_cores": psutil.cpu_count(),
        "mem": psutil.virtual_memory()._asdict(),
        "disk": psutil.disk_usage("/")._asdict(),
    })

# ---------- 服务清单 ----------
def _load_services():
    """优先读可写卷，不存在则从镜像默认模板初始化"""
    if not os.path.exists(SERVICES_FILE) and os.path.exists(SERVICES_DEFAULT):
        try:
            os.makedirs(os.path.dirname(SERVICES_FILE), exist_ok=True)
            with open(SERVICES_DEFAULT, encoding="utf-8") as src, \
                 open(SERVICES_FILE, "w", encoding="utf-8") as dst:
                dst.write(src.read())
        except Exception:
            pass
    try:
        with open(SERVICES_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []

def _clean_services(svcs):
    cleaned = []
    seen = set()
    for s in svcs:
        if not isinstance(s, dict):
            continue
        name = str(s.get("name", "")).strip()
        url = str(s.get("url", "")).strip()
        if not name or not url.startswith(("http://", "https://")):
            continue
        key = (name, url)
        if key in seen:
            continue
        seen.add(key)
        cleaned.append({
            "name": name[:50],
            "url": url[:200],
            "desc": str(s.get("desc", ""))[:100],
            "group": str(s.get("group", "其他"))[:20],
            "color": str(s.get("color", "#3b82f6"))[:9],
        })
    return cleaned

def _save_services(svcs):
    os.makedirs(os.path.dirname(SERVICES_FILE), exist_ok=True)
    with open(SERVICES_FILE, "w", encoding="utf-8") as f:
        json.dump(svcs, f, ensure_ascii=False, indent=2)

@app.route("/api/services")
def api_services():
    return jsonify({"services": _load_services()})

@app.route("/api/services", methods=["POST"])
def api_services_save():
    """前端保存服务清单：校验字段后写回可写卷"""
    try:
        data = request.get_json(silent=True) or {}
        svcs = data.get("services")
        if not isinstance(svcs, list):
            return jsonify({"error": "services 必须是数组", "saved": False}), 400
        cleaned = _clean_services(svcs)
        _save_services(cleaned)
        return jsonify({"saved": True, "count": len(cleaned)})
    except Exception as e:
        return jsonify({"error": str(e), "saved": False}), 500

# ---------- 内网扫描 ----------
def _norm_hostport(url):
    """解析 URL 的 (host, port)，用于判重"""
    try:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        port = u.port or (443 if u.scheme == "https" else 80)
        return host, port
    except Exception:
        return "", 0

def _http_title(ip, port, scheme, timeout=1.5):
    """请求首页，返回 (ok, title, fp)。ok=True 表示收到了合法 HTTP 响应；fp 为正文指纹"""
    import urllib.request
    import urllib.error
    ctx = None
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    url = f"{scheme}://{ip}:{port}/"
    req = urllib.request.Request(url, headers={"User-Agent": "nav-scan/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            body = r.read(65536)
            ok = True
    except urllib.error.HTTPError as e:
        # 有 HTTP 状态码也算服务（比如 401/403/404 的登录页）
        ok = True
        try:
            body = e.read(65536)
        except Exception:
            body = b""
    except Exception:
        return False, "", ""
    try:
        text = body.decode("utf-8", errors="ignore")
    except Exception:
        text = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    title = re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
    fp = hashlib.md5(body[:4096]).hexdigest() if len(body) >= 64 else ""
    return ok, title[:60], fp

def _probe(ip, port):
    """TCP 探测 + HTTP/HTTPS 协议识别，返回候选 dict 或 None"""
    try:
        with socket.create_connection((ip, port), timeout=0.35):
            pass
    except Exception:
        return None
    # 根据端口猜优先协议，另一个作为兜底
    order = ("https", "http") if port in (443, 8443, 8006, 56601) else ("http", "https")
    for scheme in order:
        ok, title, fp = _http_title(ip, port, scheme)
        if ok:
            default_port = 443 if scheme == "https" else 80
            url = f"{scheme}://{ip}:{port}" if port != default_port else f"{scheme}://{ip}"
            name = title or f"{ip}:{port}"
            # 常见标题裁剪
            name = re.sub(r"^(Welcome to|Index of)\s*", "", name, flags=re.I).strip() or f"{ip}:{port}"
            return {
                "name": name,
                "url": url,
                "desc": f"自动发现 · {ip}:{port}",
                "group": "自动发现",
                "color": SCAN_COLORS[(port + sum(map(ord, ip))) % len(SCAN_COLORS)],
                "_sortip": ip, "_port": port, "_title": title, "_fp": fp,
            }
    return None

def _scan(cidr):
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except Exception as e:
        raise ValueError(f"无效网段: {cidr} ({e})")
    hosts = [str(ip) for ip in net.hosts()]
    # 控制规模，避免误填大网段把服务器打满
    if len(hosts) > 1024:
        raise ValueError("网段过大，最多支持 /22 以内（1024 个地址）")
    tasks = [(ip, port) for ip in hosts for port in SCAN_PORTS]
    found = []
    with ThreadPoolExecutor(max_workers=256) as ex:
        futs = [ex.submit(_probe, ip, port) for ip, port in tasks]
        for f in as_completed(futs):
            try:
                r = f.result()
                if r:
                    found.append(r)
            except Exception:
                pass
    def _skey(s):
        try:
            return ([int(x) for x in s.get("_sortip", "0.0.0.0").split(".")], int(s.get("_port", 0)))
        except Exception:
            return ([0, 0, 0, 0], 0)
    found.sort(key=_skey)
    return found

@app.route("/api/scan/info")
def api_scan_info():
    return jsonify({"cidr": SCAN_CIDR, "ports": SCAN_PORTS})

def _public(c):
    return {k: v for k, v in c.items() if not k.startswith("_")}

def _dedupe_found(found, services):
    """合并同一 IP 的重复入口，并过滤掉已存在的服务。
    判定同一服务：标题相同（非空），或标题都为空且首页正文指纹相同。
    已存在判定：同 host:port；或同 IP 已有同名服务；或同 IP 已有 80/443 默认入口。
    """
    existing_hp = set()
    ip_names = {}
    ip_default = {}
    for s in services:
        h, p = _norm_hostport(s.get("url", ""))
        existing_hp.add((h, p))
        if h:
            ip_names.setdefault(h, set()).add(str(s.get("name", "")).strip().lower())
            if p in (80, 443):
                ip_default.setdefault(h, set()).add(p)

    # 1) 同一 IP 多端口合并：保留优先级 80 > 443 > 其他小端口
    by_ip = {}
    for c in found:
        by_ip.setdefault(c.get("_sortip", ""), []).append(c)
    merged = []
    for ip, cands in by_ip.items():
        cands.sort(key=lambda x: (0 if x.get("_port") == 80 else 1 if x.get("_port") == 443 else 2, x.get("_port", 0)))
        kept = []
        for c in cands:
            t = (c.get("_title") or "").strip().lower()
            fp = c.get("_fp") or ""
            dup = False
            for k in kept:
                kt = (k.get("_title") or "").strip().lower()
                if t and t == kt:
                    dup = True; break
                if not t and not kt and fp and fp == (k.get("_fp") or ""):
                    dup = True; break
            if not dup:
                kept.append(c)
        merged.extend(kept)

    # 2) 与已有服务去重
    added, skipped = [], []
    for c in merged:
        h, p = _norm_hostport(c["url"])
        t = (c.get("_title") or "").strip().lower()
        if (h, p) in existing_hp:
            skipped.append(c); continue
        if t and t in ip_names.get(h, set()):
            skipped.append(c); continue
        if p in (80, 443) and ip_default.get(h):
            skipped.append(c); continue
        existing_hp.add((h, p))
        if h:
            ip_names.setdefault(h, set()).add(c.get("name", "").strip().lower())
            if t:
                ip_names[h].add(t)
            if p in (80, 443):
                ip_default.setdefault(h, set()).add(p)
        added.append(c)
    return added, skipped

@app.route("/api/scan", methods=["POST"])
def api_scan():
    """扫描内网 Web 服务并自动合并到服务清单（跨端口识别同一服务去重）"""
    try:
        data = request.get_json(silent=True) or {}
        cidr = str(data.get("cidr") or SCAN_CIDR).strip()
        t0 = time.time()
        found = _scan(cidr)

        services = _load_services()
        added, skipped = _dedupe_found(found, services)
        for cand in added:
            services.append(_public(cand))
        if added:
            _save_services(_clean_services(services))
        return jsonify({
            "ok": True, "cidr": cidr, "found": len(found),
            "added": [_public(c) for c in added], "skipped": len(skipped),
            "elapsed": round(time.time() - t0, 1),
        })
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route("/")
def index():
    return send_file("static/index.html")

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "80"))
    app.run(host="0.0.0.0", port=port, threaded=True)