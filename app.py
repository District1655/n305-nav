#!/usr/bin/env python3
"""N305 Debian 导航页后端：系统状态 + 服务清单（可编辑）+ 内网服务扫描 + 自签证书"""
import os
import re
import json
import time
import ssl
import socket
import hashlib
import ipaddress
import threading
import datetime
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

# ---------- 自签证书（本地根 CA + 服务器证书） ----------
CERT_DIR = "/app/data/certs"
CA_CERT = os.path.join(CERT_DIR, "ca.crt")
CA_KEY = os.path.join(CERT_DIR, "ca.key")
SRV_CERT = os.path.join(CERT_DIR, "server.crt")
SRV_KEY = os.path.join(CERT_DIR, "server.key")
CERT_INFO = os.path.join(CERT_DIR, "info.json")
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "443"))
HTTPS_ENABLED = os.environ.get("HTTPS_ENABLED", "1") != "0"

def _parse_sans(items):
    out = set()
    for it in items:
        it = str(it).strip()
        if not it:
            continue
        try:
            ipaddress.ip_address(it)
            out.add(("ip", it))
        except ValueError:
            if re.match(r"^[A-Za-z0-9*.\-_]+$", it):
                out.add(("dns", it))
    return sorted(out, key=lambda x: (x[0], x[1]))

def _default_sans():
    items = ["localhost", "127.0.0.1", socket.gethostname()]
    items += [s.strip() for s in os.environ.get("CERT_SANS", "").split(",") if s.strip()]
    return _parse_sans(items)

def _write_pem(path, data):
    with open(path, "wb") as f:
        f.write(data)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass

def _gen_ca():
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Local Nav Root CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Local Nav"),
    ])
    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _write_pem(CA_KEY, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    _write_pem(CA_CERT, cert.public_bytes(serialization.Encoding.PEM))
    return cert, key

def _gen_server(ca_cert, ca_key, sans):
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cn = next((v for t, v in sans if t == "dns" and v != "localhost"),
              sans[0][1] if sans else "localhost")
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Local Nav"),
    ])
    san_list = [x509.DNSName(v) if t == "dns" else x509.IPAddress(ipaddress.ip_address(v))
                for t, v in sans]
    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                     key_encipherment=True, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=False, crl_sign=False,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                       critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write_pem(SRV_KEY, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    _write_pem(SRV_CERT, cert.public_bytes(serialization.Encoding.PEM))
    return cert

def _load_key(path):
    from cryptography.hazmat.primitives import serialization
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def _cert_info():
    from cryptography import x509
    info = {"enabled": HTTPS_ENABLED, "https_port": HTTPS_PORT, "sans": [], "ca_fingerprint": ""}
    try:
        with open(CERT_INFO, encoding="utf-8") as f:
            info.update(json.load(f))
        with open(CA_CERT, "rb") as f:
            ca = x509.load_pem_x509_certificate(f.read())
        info["ca_fingerprint"] = ca.fingerprint(hashes_sha256()).hex(":")
    except Exception:
        pass
    return info

def hashes_sha256():
    from cryptography.hazmat.primitives import hashes
    return hashes.SHA256()

def ensure_certs(sans=None):
    """确保本地根 CA 和服务器证书存在；不存在则生成。返回 info"""
    os.makedirs(CERT_DIR, exist_ok=True)
    if not (os.path.exists(CA_CERT) and os.path.exists(CA_KEY)):
        ca_cert, ca_key = _gen_ca()
    else:
        from cryptography import x509
        with open(CA_CERT, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
        ca_key = _load_key(CA_KEY)
    explicit = bool(sans)
    if not explicit:
        if os.path.exists(CERT_INFO):
            try:
                with open(CERT_INFO, encoding="utf-8") as f:
                    sans = _parse_sans(json.load(f).get("sans", []))
            except Exception:
                sans = None
        sans = sans or _default_sans()
    if explicit or not (os.path.exists(SRV_CERT) and os.path.exists(SRV_KEY)):
        cert = _gen_server(ca_cert, ca_key, sans)
        na = getattr(cert, "not_valid_after_utc", None)
        na_str = na.replace(tzinfo=None).isoformat(timespec="seconds") if na else cert.not_valid_after.isoformat(timespec="seconds")
        info = {
            "sans": [v for t, v in sans],
            "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "not_after": na_str,
        }
        with open(CERT_INFO, "w", encoding="utf-8") as f:
            json.dump(info, f, ensure_ascii=False, indent=2)
    return _cert_info()

@app.route("/api/cert")
def api_cert():
    return jsonify(_cert_info())

@app.route("/api/cert/ca.crt")
def api_cert_ca():
    if not os.path.exists(CA_CERT):
        return jsonify({"error": "CA 尚未生成"}), 404
    return send_file(CA_CERT, mimetype="application/x-x509-ca-cert",
                     as_attachment=True, download_name="local-nav-root-ca.crt")

@app.route("/api/cert/regenerate", methods=["POST"])
def api_cert_regenerate():
    """按给定 SAN 列表重新签发服务器证书（沿用现有根 CA，客户端信任一次即可）"""
    try:
        data = request.get_json(silent=True) or {}
        raw = data.get("sans", "")
        items = raw if isinstance(raw, list) else re.split(r"[\s,;，；]+", str(raw))
        sans = _parse_sans(items)
        if not sans:
            return jsonify({"ok": False, "error": "请填写至少一个 IP 或域名"}), 400
        info = ensure_certs(sans)
        info["ok"] = True
        info["need_restart"] = True
        return jsonify(info)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route("/")
def index():
    return send_file("static/index.html")

if __name__ == "__main__":
    try:
        ensure_certs()
    except Exception as e:
        print("cert init failed:", e)
    port = int(os.environ.get("PORT", "80"))
    use_https = HTTPS_ENABLED and os.path.exists(SRV_CERT) and os.path.exists(SRV_KEY)
    if use_https:
        from werkzeug.serving import make_server
        http_srv = make_server("0.0.0.0", port, app, threaded=True)
        https_srv = make_server("0.0.0.0", HTTPS_PORT, app, threaded=True,
                                ssl_context=(SRV_CERT, SRV_KEY))
        threading.Thread(target=https_srv.serve_forever, daemon=True).start()
        print(f"nav listening: http :{port}, https :{HTTPS_PORT}")
        http_srv.serve_forever()
    else:
        app.run(host="0.0.0.0", port=port, threaded=True)