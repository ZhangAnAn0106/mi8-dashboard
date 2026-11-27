#!/usr/bin/env python3
"""Mi8 unified monitoring dashboard server (Python stdlib only).

Serves one page showing BOTH the Xray gateway proxy traffic AND AdGuard Home
stats. No pip dependencies, no root needed (listens on 8080).

Endpoints:
  GET /              -> dashboard HTML (index.html, same directory)
  GET /api/proxy     -> JSON: Xray status (TCP probe of 127.0.0.1:12346,
                        since Xray runs as root and pgrep can't see it),
                        last_activity (timestamp of the newest log line),
                        outbound nodes, recent connections parsed from
                        ~/xray/gw.log (last ~30 entries)
  GET /api/traffic?sub=<url-encoded-subscription-url>
  POST /api/traffic     -> JSON body {"sub": "..."}
                     Returns the CACHED usage (auto-refreshed every 6h
                     by a background thread; see below), plus
                     "fetched_at". With a "sub" it does a one-off live
                     fetch instead. Without a stored subscription
                     returns {"ok": false, "error": "no_subscription"}.
  POST /api/traffic/save {"sub": "..."} -> saves the subscription URL
                     to subscription.txt (mode 0600) for auto-update.
  POST /api/traffic/refresh {"sub": "..."} (optional) -> forces a live
                     fetch now and updates the cache.
                     The server never logs or stores the subscription
                     URL except in subscription.txt (owner-only).
  GET /api/time      -> {"ok": true, "now": "YYYY-MM-DD HH:MM:SS",
                     "ts": <unix>, "tz": "<local timezone>"}: the Mi8
                     server clock, shown in the panel header so
                     server-derived times stay consistent.
  GET /api/agh?u=<user>&p=<pass>
  POST /api/agh      -> JSON body {"u": ..., "p": ...}
                     Proxies to AGH /control/stats + /control/query_log with
                     HTTP Basic Auth using the supplied credentials, and
                     NORMALIZES the response (AGH's shapes vary: scalar
                     stats may arrive as per-interval arrays, top domains
                     as object maps or [domain, count] pairs). Returns
                     {"stats": {"total", "blocked", "blocked_pct",
                     "top_blocked": [{domain, count}],
                     "top_queried": [{domain, count}]},
                     "query_log": {"entries": [{time, client, domain,
                     "blocked": bool}]}}.
                     The server never stores any password.
                     On failure returns {"error": "agh_unreachable"} or
                     {"error": "agh_auth_failed"} with HTTP 200.
  GET /api/version   -> {"version": VERSION}
  POST /api/update   -> downloads the latest server.py + index.html from
                     the public GitHub repo (see GH_RAW_BASE below),
                     validates them (markers + valid Python), replaces
                     the live files, then restarts itself with execv.
                     Returns {"ok": true, "version": "<new>"}
                     (+ "already_latest": true if unchanged) or
                     {"ok": false, "error": "fetch_failed"} /
                     {"ok": false, "error": "download_invalid"}.
  GET /api/nodes?sub=<url-encoded> / POST /api/nodes {"sub": "..."}
                     -> fetch the airport subscription, parse VLESS links
                     into [{name, tag, address, port, uuid, security,
                     type, sni, fp, pbk, sid, flow, path, host}].
                     Non-VLESS lines and malformed links are skipped.
  POST /api/nodes/ping {"nodes": [{address, port}, ...]}
                     -> TCP-connect latency per node (concurrent, 3s
                     timeout): {"ok": True, "results": [ms or -1, ...]}.
                     Address+port only — no UUIDs, no subscription URL.
  GET /api/gateway  -> current gateway outbounds [{tag, protocol,
                     address, port}] + balancer selector tags +
                     panel-added (custom) tags.
  POST /api/gateway/add {"node": {...}} -> append a VLESS outbound, add
                     its tag to the balancer selector + observatory
                     subjectSelector, validate with xray -test, then
                     restart the gateway via su + restart-gw.sh.
  POST /api/gateway/remove {"tag": "..."} -> remove a panel-added node.
                     Built-in 日本-AWS01 / 日本-东京02 are protected.

Run on the Mi8 (Termux):
  python3 ~/mi8-dashboard/server.py
Then open http://192.168.5.200:8080 in a browser on the LAN.

Public access (see PUBLIC_ACCESS.md): the server binds dual-stack
(:: port 8080, IPv4+IPv6), so it is reachable on the LAN, via
Tailscale, and on the Mi8's public IPv6. A password file
.panel-password (mode 0600, in this directory) enables HTTP Basic
Auth on every request; without the file the panel is open. The
password is set by the user on the Mi8 and is never stored anywhere
else. There is no HTTPS, so the password travels in plaintext.
  POST /api/password {"new_password": "..."} -> change the panel
                     password from the panel UI. Validates (non-empty
                     after stripping, at most 200 chars), writes
                     .panel-password atomically (mode 0600) and updates
                     the in-memory password at once, so the new password
                     works immediately with no restart. Behind the same
                     auth check as every other /api/* endpoint; when no
                     password is set yet, this is also how the first
                     password is set.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import hmac
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.7.2"

# Local HTTP proxy inbound on the gateway Xray (added by
# setup-gw-http-proxy.py). The panel routes its outbound fetches
# (GitHub self-update, subscription, traffic) through it, so they work
# without the Mi8's own proxy software — which breaks the gateway chain
# when left on. Localhost services (AGH on 127.0.0.1:18080) are never
# proxied. If the proxy is down, each fetch retries once directly.
LOCAL_HTTP_PROXY = "http://127.0.0.1:12347"

# Public GitHub repo holding the latest dashboard files (no secrets).
# The parent creates repo ZhangAnAn0106/mi8-dashboard (branch main) and
# pushes server.py + index.html there; the panel updates itself from it.
GH_RAW_BASE = "https://raw.githubusercontent.com/ZhangAnAn0106/mi8-dashboard/main"
GH_SERVER_URL = GH_RAW_BASE + "/server.py"
GH_INDEX_URL = GH_RAW_BASE + "/index.html"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INDEX_HTML = os.path.join(BASE_DIR, "index.html")
GW_LOG = os.path.expanduser("~/xray/gw.log")
AGH_BASE = "http://127.0.0.1:18080"

NODES = [
    {"tag": "日本-AWS01", "host": "pq.aws48.yydjc.top:443", "proto": "VLESS + Reality"},
    {"tag": "日本-东京02", "host": "unamecf.xn--ghqu5fm27b67w.com:443", "proto": "VLESS + WS + TLS"},
]

# --- Gateway nodes ----------------------------------------------------------
# Pick a node from the airport subscription and add it to the gateway Xray.
# The dashboard runs as the plain Termux user while the gateway Xray runs
# as root, so restarting the gateway must go through su + restart-gw.sh;
# if that fails the panel shows the manual restart command instead.
# Env overrides exist only for testing on the VM; the defaults are the
# real Mi8 paths.
GW_CONFIG = os.environ.get("MI8_GW_CONFIG", os.path.expanduser("~/xray/config-gw.json"))
XRAY_BIN = os.environ.get("MI8_XRAY_BIN", os.path.expanduser("~/xray/xray"))
CUSTOM_NODES_FILE = os.environ.get(
    "MI8_CUSTOM_NODES", os.path.join(BASE_DIR, "custom-nodes.json"))
GW_RESTART_CMD = os.environ.get(
    "MI8_GW_RESTART", "su -c 'sh /data/data/com.termux/files/home/restart-gw.sh'")
BUILTIN_TAGS = {"日本-AWS01", "日本-东京02"}

# --- gw.log parsing -------------------------------------------------------

TS_RE = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})")
SRC_RE = re.compile(r"from (\d+\.\d+\.\d+\.\d+):\d+")
DOMAIN_RE = re.compile(r"tcp:([A-Za-z0-9_.\-]+):\d+")
IP_RE = re.compile(r"tcp:(\d+\.\d+\.\d+\.\d+):\d+")


def parse_log_line(line):
    """Parse one gw.log line into a connection entry, or None if not useful."""
    m = TS_RE.search(line)
    ts = m.group(1) if m else ""
    src = ""
    sm = SRC_RE.search(line)
    if sm:
        src = sm.group(1)

    # Outbound tunneling lines: most informative (domain + exit node).
    if "tunneling request" in line:
        dm = DOMAIN_RE.search(line)
        domain = dm.group(1) if dm else ""
        if "pq.aws48" in line:
            route = "日本-AWS01"
        elif "unamecf" in line:
            route = "日本-东京02"
        else:
            route = "日本"
        if not domain:
            return None
        return {"time": ts, "src": src, "domain": domain, "route": route}

    # Dispatcher detour lines: domain + route.
    if "taking detour" in line:
        dm = DOMAIN_RE.search(line)
        domain = dm.group(1) if dm else ""
        if not domain:
            return None
        if "[direct]" in line:
            route = "直连"
        elif "[blocked]" in line or "blocked" in line:
            route = "拦截"
        else:
            route = "直连"
        return {"time": ts, "src": src, "domain": domain, "route": route}

    # Accepted-connection lines: source IP + route, no domain (fallback).
    if "accepted tcp:" in line and "[gateway-transparent" in line:
        im = IP_RE.search(line)
        ip = im.group(1) if im else ""
        if not ip:
            return None
        if "-> direct" in line:
            route = "直连"
        elif "-> blocked" in line:
            route = "拦截"
        else:
            route = "直连"
        return {"time": ts, "src": src, "domain": ip, "route": route}

    return None


def probe_xray():
    """Check whether the gateway Xray is listening on 127.0.0.1:12346.

    The dashboard runs as the plain Termux user while the gateway Xray
    runs as root, so a pgrep/ps check cannot see the root process and
    falsely reports it as stopped. A TCP connect probe works regardless
    of which user owns the process.
    """
    try:
        with socket.create_connection(("127.0.0.1", 12346), timeout=1):
            return True
    except OSError:
        return False


def read_proxy():
    """Return proxy status + recent connections parsed from gw.log."""
    running = probe_xray()

    entries = []
    try:
        with open(GW_LOG, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except FileNotFoundError:
        lines = []
    except Exception:
        lines = []

    # Newest first; stop once we have enough entries.
    for line in reversed(lines[-2000:]):
        try:
            e = parse_log_line(line)
        except Exception:
            e = None
        if e is not None:
            entries.append(e)
            if len(entries) >= 30:
                break
    entries.reverse()

    counts = {"直连": 0, "日本-AWS01": 0, "日本-东京02": 0, "日本": 0, "拦截": 0}
    for e in entries:
        if e["route"] in counts:
            counts[e["route"]] += 1
    last_activity = ""
    for line in reversed(lines):
        m = TS_RE.search(line)
        if m:
            last_activity = m.group(1)
            break
    return {
        "xray_running": running,
        "nodes": NODES,
        "entries": entries,
        "counts": counts,
        "log_lines": len(lines),
        "last_activity": last_activity,
    }


# --- AGH proxy ------------------------------------------------------------

def agh_get(path, user, password):
    """GET one AGH control endpoint with Basic Auth. Returns parsed JSON."""
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        AGH_BASE + path,
        headers={"Authorization": "Basic " + token},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)


# --- AGH response normalization -------------------------------------------
# AGH v1.0.0's /control/stats is inconsistent about shapes, and the exact
# shape varies: dns_queries / blocked_filtering are per-interval ARRAYS of
# numbers in the real response (the total is their sum), while other
# builds expose them as scalars; top_* domains come back as object maps
# (domain -> count) or as arrays of [domain, count] pairs. The old
# frontend rendered an array as a number (comma-joined garbage) and
# called .slice() on an object (empty rows). Normalize server-side into
# one clean contract so the frontend only has to display it.

def _num_or_none(v):
    """Return v if it is a finite non-bool number, else None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)) and v == v and abs(v) != float("inf"):
        return v
    return None


def _sum_stat(v):
    """Sum a stat that may be a scalar, an array of numbers, or an
    object map of numbers. Returns None if nothing usable is present."""
    n = _num_or_none(v)
    if n is not None:
        return n
    if isinstance(v, list):
        total = 0
        ok = False
        for x in v:
            xn = _num_or_none(x)
            if xn is not None:
                total += xn
                ok = True
        return total if ok else None
    if isinstance(v, dict):
        total = 0
        ok = False
        for x in v.values():
            xn = _num_or_none(x)
            if xn is not None:
                total += xn
                ok = True
        return total if ok else None
    return None


def _top_domains(v):
    """Normalize top domains into [{domain, count}] sorted desc, top 10.
    Accepts an object map, an array of [domain, count] pairs, or an
    array of {domain|name, count} objects."""
    pairs = []
    if isinstance(v, dict):
        for k, c in v.items():
            cn = _num_or_none(c)
            pairs.append({"domain": str(k), "count": cn if cn is not None else 0})
    elif isinstance(v, list):
        for item in v:
            if isinstance(item, list) and len(item) >= 2:
                cn = _num_or_none(item[1])
                pairs.append({"domain": str(item[0]), "count": cn if cn is not None else 0})
            elif isinstance(item, dict):
                d = item.get("domain") or item.get("name") or item.get("key") or ""
                c = item.get("count")
                if c is None:
                    c = item.get("value")
                cn = _num_or_none(c)
                if d:
                    pairs.append({"domain": str(d), "count": cn if cn is not None else 0})
            elif isinstance(item, str) and item:
                pairs.append({"domain": item, "count": 0})
    pairs.sort(key=lambda p: p["count"], reverse=True)
    return pairs[:10]


def _fmt_qtime(raw):
    """Format a query-log time (RFC3339 string or epoch number)."""
    if isinstance(raw, str) and raw:
        s = raw.replace("T", " ").replace("Z", "+00:00")
        # Strip the timezone suffix for display: "2026-11-27 15:00:25"
        return s[:19]
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        import datetime
        ts = raw / 1000.0 if raw > 1e12 else raw
        try:
            return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            return ""
    return ""


def _q_blocked(q):
    """True if a query-log entry was blocked by a filter."""
    if isinstance(q.get("blocked"), bool):
        return q["blocked"]
    reason = str(q.get("reason") or "").lower()
    status = str(q.get("status") or "").lower()
    if reason.startswith("filtered") or status.startswith("filtered"):
        return True
    if reason.startswith("notfiltered") or reason.startswith("rewritten"):
        return False
    if "filtered" in status:
        return True
    if status in ("allowed", "ok", "success"):
        return False
    return False


def _norm_stats(stats):
    """Normalize /control/stats into a clean dict."""
    if not isinstance(stats, dict):
        return {"total": None, "blocked": None, "blocked_pct": None,
                "top_blocked": [], "top_queried": []}
    total = _sum_stat(stats.get("dns_queries"))
    blocked = _sum_stat(stats.get("blocked_filtering"))
    pct = _num_or_none(stats.get("blocked_percentage"))
    if pct is None and total and blocked is not None and total > 0:
        pct = round(blocked / total * 100, 1)
    return {
        "total": total,
        "blocked": blocked,
        "blocked_pct": pct,
        "top_blocked": _top_domains(stats.get("top_blocked_domains")),
        "top_queried": _top_domains(stats.get("top_queried_domains")),
    }


def _norm_query_log(qlog):
    """Normalize /control/query_log into [{time, client, domain, blocked}]."""
    data = None
    if isinstance(qlog, dict):
        data = qlog.get("data") or qlog.get("entries") or qlog.get("logs")
    elif isinstance(qlog, list):
        data = qlog
    if not isinstance(data, list):
        return []
    entries = []
    for q in data[:30]:
        if not isinstance(q, dict):
            continue
        question = q.get("question") if isinstance(q.get("question"), dict) else {}
        domain = (question.get("name") or question.get("domain")
                  or q.get("domain") or q.get("name") or "")
        client = q.get("client") or q.get("client_id") or q.get("client_name") or ""
        entries.append({
            "time": _fmt_qtime(q.get("time")),
            "client": str(client),
            "domain": str(domain),
            "blocked": _q_blocked(q),
        })
    return entries


def read_agh(user, password):
    """Fetch AGH stats + recent query log, normalized. Returns a dict
    {"stats": {...}, "query_log": {"entries": [...]}} or {"error": ...}."""
    try:
        stats = agh_get("/control/stats", user, password)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            return {"error": "agh_auth_failed"}
        return {"error": "agh_unreachable"}
    except Exception:
        return {"error": "agh_unreachable"}
    # Query log: try with limit first, fall back to the bare endpoint.
    qlog = None
    for path in ("/control/query_log?limit=30", "/control/query_log"):
        try:
            qlog = agh_get(path, user, password)
            break
        except Exception:
            continue
    if qlog is None:
        qlog = {"data": []}
    return {"stats": _norm_stats(stats), "query_log": {"entries": _norm_query_log(qlog)}}



# --- Subscription traffic ---------------------------------------------------

USERINFO_RE = re.compile(r"(\w+)\s*=\s*(\d+)")
TRAFFIC_UA = (
    "Mozilla/5.0 (Linux; Android 14; Mi 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
)

# Subscription backends usually only attach the Subscription-Userinfo
# header when the request looks like it comes from a proxy client
# (Clash / Mihomo / Sing-Box), and omit it for a plain browser
# User-Agent — which is why the panel showed "no_userinfo" even though
# the fetch itself succeeded. Primary UA is ClashMeta (the Mihomo
# client identifier, the most widely recognized subscription-client UA;
# it contains "Clash", so it also matches backends that check for the
# "Clash" substring). If the response still carries no usable header,
# one retry is made with a different client family (Sing-Box) before
# giving up. TRAFFIC_UA (browser) is kept for fetch_sub_nodes, which
# only needs the subscription body, not the header.
TRAFFIC_UA_CLIENT = "ClashMeta/1.0"
TRAFFIC_UA_CLIENT_FALLBACK = "sing-box/1.0"


# --- Outbound fetch helper ------------------------------------------------
# The Mi8's direct connection cannot reach GitHub or the subscription
# host, so the panel's outbound fetches go through the gateway's local
# HTTP proxy inbound (127.0.0.1:12347, added by setup-gw-http-proxy.py),
# which routes them out via the gateway's Japan nodes. If the proxy is
# down (gateway not yet patched, or not running), the same fetch is
# retried once directly before the caller sees a failure. Localhost
# services (AGH) never use this helper.

def _open_url(url, headers, timeout):
    """Fetch url, preferring the gateway local HTTP proxy, falling back
    to a direct connection if the proxy attempt fails. Returns the
    response object (use as a context manager). Raises the direct
    attempt's exception if both fail. A fresh Request is built for
    each attempt: the proxy attempt mutates the Request (set_proxy),
    so reusing one object would make the direct retry use the dead
    proxy too."""
    def _req():
        return urllib.request.Request(url, headers=headers)
    proxy_opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": LOCAL_HTTP_PROXY,
                                     "https": LOCAL_HTTP_PROXY}))
    try:
        return proxy_opener.open(_req(), timeout=timeout)
    except Exception:
        pass
    direct_opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}))
    return direct_opener.open(_req(), timeout=timeout)


def read_traffic(sub_url):
    """Fetch a subscription URL and parse its Subscription-Userinfo header.

    The fetch identifies as a proxy client (ClashMeta first, then
    Sing-Box once) because subscription backends only attach the
    userinfo header for client User-Agents, not for browsers.

    Returns {"ok": True, "used_bytes": N, "total_bytes": N,
             "remaining_bytes": N, "expire": <unix-ts or null>}
    or {"ok": False, "error": "no_userinfo"} / {"ok": False, "error":
    "fetch_failed"}. The subscription URL is never logged or stored.

    Retry rule: a response with no usable userinfo header (missing, or
    no "total") is retried ONCE with the fallback UA. A network error
    on the first attempt returns "fetch_failed" immediately (no UA
    retry); a network error on the retry attempt falls through to
    "no_userinfo", since the first attempt already proved the server
    responds.
    """
    if not sub_url or not sub_url.startswith(("http://", "https://")):
        return {"ok": False, "error": "fetch_failed"}
    for attempt, ua in enumerate((TRAFFIC_UA_CLIENT,
                                  TRAFFIC_UA_CLIENT_FALLBACK)):
        try:
            with _open_url(sub_url, {"User-Agent": ua}, 10) as resp:
                header = resp.headers.get("Subscription-Userinfo") or ""
        except Exception:
            if attempt == 0:
                return {"ok": False, "error": "fetch_failed"}
            break
        info = dict((k, int(v)) for k, v in USERINFO_RE.findall(header))
        total = info.get("total")
        if not total:
            continue
        used = info.get("upload", 0) + info.get("download", 0)
        expire = info.get("expire") or None
        return {
            "ok": True,
            "used_bytes": used,
            "total_bytes": total,
            "remaining_bytes": max(total - used, 0),
            "expire": expire,
        }
    return {"ok": False, "error": "no_userinfo"}


# --- Subscription traffic auto-update -------------------------------------
# The subscription URL can be saved on the Mi8 (subscription.txt, mode
# 0600) and a background thread re-fetches the usage every 6 hours into
# traffic-cache.json, so the panel always shows fresh numbers without
# the user pasting the link each time. The quota is monthly and usage
# changes slowly, so 6h is plenty. Fetches go through the gateway
# local HTTP proxy with direct fallback (see _open_url).
# MI8_TRAFFIC_INTERVAL exists only for testing (seconds); default 6h.

TRAFFIC_INTERVAL = int(os.environ.get("MI8_TRAFFIC_INTERVAL", "21600"))
SUBSCRIPTION_FILE = os.path.join(BASE_DIR, "subscription.txt")
TRAFFIC_CACHE_FILE = os.path.join(BASE_DIR, "traffic-cache.json")


def _load_subscription():
    """Read the saved subscription URL, or "" if none/invalid."""
    try:
        with open(SUBSCRIPTION_FILE, "r", encoding="utf-8") as f:
            sub = f.read().strip()
        return sub if sub.startswith(("http://", "https://")) else ""
    except Exception:
        return ""


def _save_subscription(sub):
    """Save the subscription URL (owner-only, mode 0600)."""
    with open(SUBSCRIPTION_FILE, "w", encoding="utf-8") as f:
        f.write(sub.strip() + "\n")
    try:
        os.chmod(SUBSCRIPTION_FILE, 0o600)
    except Exception:
        pass


def _load_traffic_cache():
    """Read traffic-cache.json; return the dict if it is a good result."""
    try:
        with open(TRAFFIC_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and data.get("ok"):
            return data
    except Exception:
        pass
    return None


def _save_traffic_cache(data):
    try:
        with open(TRAFFIC_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        try:
            os.chmod(TRAFFIC_CACHE_FILE, 0o600)
        except Exception:
            pass
    except Exception:
        pass


def _fetch_and_cache_traffic(sub_url=None):
    """Live-fetch the traffic. With no argument, uses the stored
    subscription and caches the result (saved=true). With a sub_url
    (one-off preview of a pasted link), returns the result without
    caching it (saved=false). On failure returns the error dict."""
    stored = sub_url is None
    sub = sub_url or _load_subscription()
    if not sub:
        return {"ok": False, "error": "no_subscription"}
    result = read_traffic(sub)
    if not result.get("ok"):
        return result
    result = dict(result)
    result["fetched_at"] = datetime.now().isoformat(timespec="seconds")
    result["saved"] = stored
    if stored:
        _save_traffic_cache(result)
    return result


def get_traffic_cached():
    """The value /api/traffic returns: the cache if present, else one
    live fetch (if a subscription is stored), else no_subscription."""
    cached = _load_traffic_cache()
    if cached is not None:
        return cached
    return _fetch_and_cache_traffic()


def _traffic_auto_loop():
    """Background loop: one fetch immediately at startup (if a
    subscription is saved), then every TRAFFIC_INTERVAL seconds.
    Never dies: every cycle is wrapped so a failure just means the
    cache stays as it is until the next cycle."""
    try:
        if _load_subscription():
            _fetch_and_cache_traffic()
    except Exception:
        pass
    while True:
        try:
            time.sleep(TRAFFIC_INTERVAL)
        except Exception:
            pass
        try:
            if _load_subscription():
                _fetch_and_cache_traffic()
        except Exception:
            pass


def start_traffic_thread():
    t = threading.Thread(target=_traffic_auto_loop, daemon=True)
    t.start()
    return t


def _server_time():
    """Server local time for the panel header (and as the reference for
    server-derived times such as traffic fetched_at)."""
    now = time.localtime()
    tz = os.environ.get("TZ", "")
    if not tz:
        try:
            target = os.readlink("/etc/localtime")
            if "zoneinfo/" in target:
                tz = target.split("zoneinfo/", 1)[1]
        except Exception:
            pass
    if not tz:
        tz = time.strftime("%Z", now) or time.strftime("%z", now)
    return {
        "ok": True,
        "now": time.strftime("%Y-%m-%d %H:%M:%S", now),
        "ts": int(time.time()),
        "tz": tz,
    }


# --- Self-update ----------------------------------------------------------
# The panel updates itself from the public GitHub repo
# ZhangAnAn0106/mi8-dashboard (branch main). No secrets involved: both
# files are public. The update downloads to temp files, validates them
# (expected markers + valid Python), replaces the live files, then the
# server restarts itself with os.execv so the new code takes over.

UPDATE_UA = (
    "Mozilla/5.0 (Linux; Android 14; Mi 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
)
VERSION_RE = re.compile(r'^\s*VERSION\s*=\s*["\']([^"\']+)["\']', re.M)


def _download(url, dest):
    """Download url to dest. Returns True on success, False on any error."""
    try:
        with _open_url(url, {"User-Agent": UPDATE_UA}, 15) as resp:
            data = resp.read()
    except Exception:
        return False
    try:
        with open(dest, "wb") as f:
            f.write(data)
    except Exception:
        return False
    return True


def _valid_server_py(path):
    """Check a downloaded server.py: non-empty, has markers, valid Python."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except Exception:
        return False
    if not text.strip():
        return False
    if "VERSION =" not in text:
        return False
    if "mi8-dashboard" not in text and "8080" not in text:
        return False
    try:
        compile(text, path, "exec")
    except SyntaxError:
        return False
    return True


def _valid_index_html(path):
    """Check a downloaded index.html: non-empty, has expected markers."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except Exception:
        return False
    if not text.strip():
        return False
    return "小米8" in text and "监控面板" in text


def _extract_version(path):
    """Read the VERSION = "..." line out of a downloaded server.py."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except Exception:
        return None
    m = VERSION_RE.search(text)
    return m.group(1) if m else None


def do_update():
    """Download the latest files, validate, replace, report.

    Returns (payload, new_version_or_None). The caller must send the
    payload as the HTTP response, flush it, and then restart the process
    (os.execv) if new_version is not None — the response has to reach
    the browser before the process is replaced.
    """
    tmp_server = os.path.join(BASE_DIR, "server.py.new")
    tmp_index = os.path.join(BASE_DIR, "index.html.new")
    try:
        if not _download(GH_SERVER_URL, tmp_server):
            return {"ok": False, "error": "fetch_failed"}, None
        if not _download(GH_INDEX_URL, tmp_index):
            return {"ok": False, "error": "fetch_failed"}, None
        if not _valid_server_py(tmp_server) or not _valid_index_html(tmp_index):
            return {"ok": False, "error": "download_invalid"}, None
        new_version = _extract_version(tmp_server) or VERSION
        payload = {"ok": True, "version": new_version}
        if new_version == VERSION:
            payload["already_latest"] = True
        os.replace(tmp_server, os.path.join(BASE_DIR, "server.py"))
        os.replace(tmp_index, INDEX_HTML)
        return payload, new_version
    finally:
        for p in (tmp_server, tmp_index):
            try:
                if os.path.exists(p):
                    os.remove(p)
            except Exception:
                pass


# --- Gateway nodes ----------------------------------------------------------
# Subscription parsing (VLESS only), gateway config read/write with
# xray -test validation, and restart via su + restart-gw.sh.
# The subscription URL is never logged or stored anywhere; UUIDs are
# never logged either. Panel-added node tags are tracked in
# custom-nodes.json (a plain list of tags) next to server.py; the two
# built-in Japan nodes can never be removed or edited from the panel.

UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def sanitize_tag(name):
    """Strip everything except letters/digits/Chinese/-/_; cap at 40 chars."""
    tag = re.sub(r"[^\w\-]", "", name or "", flags=re.UNICODE)
    return tag[:40]


def unique_tag(base, existing):
    """Make a tag unique among existing outbound tags (suffix -2, -3, ...)."""
    tag = base or "自定义节点"
    tag = tag[:40]
    if tag not in existing:
        return tag
    i = 2
    while True:
        suffix = "-%d" % i
        cand = tag[:40 - len(suffix)] + suffix
        if cand not in existing:
            return cand
        i += 1


def parse_vless_link(line):
    """Parse one vless:// link into a node dict, or None if not VLESS
    or malformed. Supports Reality (security=reality) and WS+TLS."""
    from urllib.parse import urlparse, parse_qs, unquote
    line = (line or "").strip()
    if not line.startswith("vless://"):
        return None
    try:
        u = urlparse(line)
        uid = unquote(u.username or "")
        address = u.hostname or ""
        port = u.port or 443
    except Exception:
        return None
    if not UUID_RE.fullmatch(uid or ""):
        return None
    if not address or not (1 <= port <= 65535):
        return None
    q = parse_qs(u.query, keep_blank_values=True)

    def q1(key, default=""):
        v = q.get(key)
        return v[0] if v else default

    name = unquote(u.fragment or "") or address
    return {
        "name": name,
        "tag": sanitize_tag(name) or "自定义节点",
        "address": address,
        "port": port,
        "protocol": "vless",
        "uuid": uid,
        "security": q1("security", "none") or "none",
        "type": q1("type", "tcp") or "tcp",
        "sni": q1("sni", ""),
        "fp": q1("fp", ""),
        "pbk": q1("pbk", ""),
        "sid": q1("sid", ""),
        "flow": q1("flow", ""),
        "path": q1("path", ""),
        "host": q1("host", ""),
        "encryption": q1("encryption", "none") or "none",
    }


def _decode_sub_body(raw):
    """Decode a subscription body: base64 (standard or URL-safe, padding
    optional) if it looks like base64, otherwise treat it as plain text."""
    text = raw.decode("utf-8", errors="replace").strip()
    compact = re.sub(r"\s+", "", text)
    try:
        padded = compact + "=" * (-len(compact) % 4)
        decoded = base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")
        if "://" in decoded:
            return decoded
    except Exception:
        pass
    return text


def fetch_sub_nodes(sub_url):
    """Fetch the subscription URL and parse its VLESS links.

    Returns {"ok": True, "nodes": [...]} or {"ok": False, "error":
    "fetch_failed"}. The subscription URL is never logged or stored.
    """
    if not sub_url or not sub_url.startswith(("http://", "https://")):
        return {"ok": False, "error": "fetch_failed"}
    try:
        with _open_url(sub_url, {"User-Agent": TRAFFIC_UA}, 10) as resp:
            body = resp.read()
    except Exception:
        return {"ok": False, "error": "fetch_failed"}
    nodes = []
    for line in _decode_sub_body(body).splitlines():
        n = parse_vless_link(line)
        if n is not None:
            nodes.append(n)
    return {"ok": True, "nodes": nodes}


# --- Node latency test --------------------------------------------------------
# TCP-connect timing for subscription nodes, so the user can see which
# node is fastest before adding it to the gateway. The request carries
# address+port only — no UUIDs, no subscription URL, nothing sensitive.
# Nodes are tested concurrently so a full 61-node list finishes in
# seconds; each connect has a 3-second timeout.

PING_TIMEOUT = 3
PING_WORKERS = 20


def _ping_one(target):
    """TCP-connect to (address, port); return connect ms, or -1 on any
    failure (timeout, DNS failure, refused)."""
    address, port = target
    try:
        start = time.monotonic()
        with socket.create_connection((address, port), timeout=PING_TIMEOUT):
            return int(round((time.monotonic() - start) * 1000))
    except Exception:
        return -1


def ping_nodes(nodes):
    """Ping a list of {"address": ..., "port": ...} dicts. Returns
    {"ok": True, "results": [ms or -1, ...]} in request order."""
    targets = []
    for n in nodes:
        if not isinstance(n, dict):
            targets.append(None)
            continue
        try:
            port = int(n.get("port"))
        except Exception:
            port = None
        address = n.get("address")
        if not address or not port or not (1 <= port <= 65535):
            targets.append(None)
        else:
            targets.append((str(address), port))
    results = []
    with ThreadPoolExecutor(max_workers=PING_WORKERS) as pool:
        futures = [pool.submit(_ping_one, t) if t is not None else None
                   for t in targets]
        for f in futures:
            if f is None:
                results.append(-1)
            else:
                try:
                    results.append(f.result())
                except Exception:
                    results.append(-1)
    return {"ok": True, "results": results}


def _load_gw_config():
    """Read ~/xray/config-gw.json. Returns the dict or None."""
    try:
        with open(GW_CONFIG, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _load_custom_tags():
    """Panel-added node tags from custom-nodes.json (list of tags)."""
    try:
        with open(CUSTOM_NODES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return [str(t) for t in data]
    except Exception:
        pass
    return []


def _save_custom_tags(tags):
    try:
        with open(CUSTOM_NODES_FILE, "w", encoding="utf-8") as f:
            json.dump(tags, f, ensure_ascii=False)
        return True
    except Exception:
        return False


def _validate_gw_config(path):
    """Run xray -test on a config file. Returns (ok, detail)."""
    import subprocess
    try:
        r = subprocess.run([XRAY_BIN, "-test", "-c", path],
                           capture_output=True, text=True, timeout=15)
    except Exception as e:
        return False, str(e)[:200]
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode == 0:
        return True, ""
    return False, out.strip()[:200]


def _write_gw_config_validated(cfg):
    """Write cfg to a temp file, validate with xray -test, and replace
    the live config only if valid. Returns (ok, detail). A broken config
    is never left in place.
    NOTE: the temp file MUST end in .json — Xray decides the config
    format from the file extension, and a ".new" suffix is not a
    recognized format (xray -test fails with "Failed to get format")."""
    tmp = GW_CONFIG + ".tmp.json"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except Exception as e:
        return False, str(e)[:200]
    ok, detail = _validate_gw_config(tmp)
    if not ok:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return False, detail
    try:
        os.replace(tmp, GW_CONFIG)
    except Exception as e:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return False, str(e)[:200]
    return True, ""


def _restart_gateway():
    """Try to restart the root gateway Xray via su + restart-gw.sh.
    Returns True on success, False on any failure/timeout (never hangs)."""
    import subprocess
    try:
        r = subprocess.run(GW_RESTART_CMD, shell=True,
                           capture_output=True, text=True, timeout=15)
        return r.returncode == 0
    except Exception:
        return False


def _balancer_selectors(cfg):
    """Selector lists in routing.balancers (usually one balancer)."""
    selectors = []
    routing = cfg.get("routing") or {}
    for b in routing.get("balancers") or []:
        if isinstance(b, dict) and isinstance(b.get("selector"), list):
            selectors.append(b["selector"])
    return selectors


def _observatory_selectors(cfg):
    """Selector lists used by the observatory, adapting to whichever key
    the config uses (subjectSelector or selector)."""
    selectors = []
    obs = cfg.get("observatory") or {}
    if isinstance(obs, dict):
        for key in ("subjectSelector", "selector"):
            v = obs.get(key)
            if isinstance(v, list):
                selectors.append(v)
    return selectors


def _outbound_addr_port(ob):
    """Best-effort address/port for an outbound (VLESS vnext[0])."""
    try:
        settings = ob.get("settings") or {}
        vnext = settings.get("vnext") or []
        if vnext and isinstance(vnext[0], dict):
            return vnext[0].get("address", ""), vnext[0].get("port")
    except Exception:
        pass
    return "", None


def build_vless_outbound(node, tag):
    """Build an Xray VLESS outbound dict from a parsed node."""
    user = {"id": node["uuid"], "encryption": "none"}
    if node.get("flow"):
        user["flow"] = node["flow"]
    ob = {
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{"address": node["address"],
                                "port": node["port"],
                                "users": [user]}]},
        "streamSettings": {"network": node.get("type") or "tcp",
                           "security": node.get("security") or "none"},
    }
    sec = (node.get("security") or "none").lower()
    net = (node.get("type") or "tcp").lower()
    if sec == "tls":
        tls = {}
        if node.get("sni"):
            tls["serverName"] = node["sni"]
        if node.get("fp"):
            tls["fingerprint"] = node["fp"]
        if tls:
            ob["streamSettings"]["tlsSettings"] = tls
    elif sec == "reality":
        reality = {"spiderX": "/"}
        if node.get("sni"):
            reality["serverName"] = node["sni"]
        if node.get("fp"):
            reality["fingerprint"] = node["fp"]
        if node.get("pbk"):
            reality["publicKey"] = node["pbk"]
        if node.get("sid"):
            reality["shortId"] = node["sid"]
        ob["streamSettings"]["realitySettings"] = reality
    if net == "ws":
        ws = {"path": node.get("path") or "/"}
        if node.get("host"):
            ws["headers"] = {"Host": node["host"]}
        ob["streamSettings"]["wsSettings"] = ws
    return ob


def read_gateway():
    """Current gateway outbounds + balancer selector + custom tags."""
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    outbounds = []
    for ob in cfg.get("outbounds") or []:
        if not isinstance(ob, dict):
            continue
        addr, port = _outbound_addr_port(ob)
        outbounds.append({"tag": ob.get("tag", ""), "protocol": ob.get("protocol", ""),
                          "address": addr, "port": port})
    balancer = []
    for sel in _balancer_selectors(cfg):
        for t in sel:
            if t not in balancer:
                balancer.append(t)
    return {"ok": True, "outbounds": outbounds, "balancer": balancer,
            "custom": _load_custom_tags()}


def gateway_add(node):
    """Add a subscription node to the gateway config and restart it."""
    if not isinstance(node, dict) or not node.get("uuid") or not node.get("address"):
        return {"ok": False, "error": "bad_node"}
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    existing = {str(o.get("tag")) for o in cfg.get("outbounds") or []
                if isinstance(o, dict)}
    tag = unique_tag(sanitize_tag(node.get("name", "")) or "自定义节点", existing)
    cfg.setdefault("outbounds", []).append(build_vless_outbound(node, tag))
    for sel in _balancer_selectors(cfg):
        if tag not in sel:
            sel.append(tag)
    for sel in _observatory_selectors(cfg):
        if tag not in sel:
            sel.append(tag)
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    custom = _load_custom_tags()
    if tag not in custom:
        custom.append(tag)
        _save_custom_tags(custom)
    restarted = _restart_gateway()
    payload = {"ok": True, "tag": tag, "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


def gateway_remove(tag):
    """Remove a panel-added node from the gateway config and restart it.
    Built-in nodes are protected."""
    if tag in BUILTIN_TAGS:
        return {"ok": False, "error": "protected"}
    custom = _load_custom_tags()
    if tag not in custom:
        return {"ok": False, "error": "protected"}
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    before = len(cfg.get("outbounds") or [])
    cfg["outbounds"] = [o for o in (cfg.get("outbounds") or [])
                        if not (isinstance(o, dict) and o.get("tag") == tag)]
    if len(cfg["outbounds"]) == before:
        return {"ok": False, "error": "not_found"}
    for sel in _balancer_selectors(cfg):
        if tag in sel:
            sel.remove(tag)
    for sel in _observatory_selectors(cfg):
        if tag in sel:
            sel.remove(tag)
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    _save_custom_tags([t for t in _load_custom_tags() if t != tag])
    restarted = _restart_gateway()
    payload = {"ok": True, "tag": tag, "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


# --- Panel password (HTTP Basic Auth) --------------------------------------
# The panel can MODIFY the home gateway (add/remove proxy nodes,
# restart it) and shows traffic/AGH data, so it must not be exposed
# on a public domain without a password. The password lives in a file
# named .panel-password next to server.py, created by the user herself
# on the Mi8 (mode 0600). It is read ONCE at startup; creating it the
# first time requires restarting the panel. Afterwards the password
# can be changed from the panel itself (POST /api/password), which
# rewrites the file atomically and updates the in-memory password at
# once — no restart needed, and the new password survives restarts
# because it is persisted in the file. If the file does not exist or
# is empty, the panel runs WITHOUT auth (open, as before) and logs a
# warning. The password value is never logged, never written anywhere
# by the server except the password file itself, and is compared in
# constant time. The username is ignored — any username is accepted,
# only the password is checked.

PANEL_PASSWORD = ""
PANEL_PASSWORD_FILE = os.environ.get(
    "MI8_PANEL_PASSWORD_FILE", os.path.join(BASE_DIR, ".panel-password"))
PANEL_AUTH_REALM = "mi8-dashboard"
PANEL_PASSWORD_MAX_LEN = 200


def load_panel_password():
    """Read .panel-password once at startup into PANEL_PASSWORD."""
    global PANEL_PASSWORD
    try:
        with open(PANEL_PASSWORD_FILE, "r", encoding="utf-8",
                  errors="replace") as f:
            PANEL_PASSWORD = f.read().strip()
    except Exception:
        PANEL_PASSWORD = ""
    if PANEL_PASSWORD:
        print("Panel password protection enabled (.panel-password found).")
    else:
        print("WARNING: no .panel-password found — panel is open, "
              "create the file to enable password protection.")


def save_panel_password(new_password):
    """Atomically write new_password to the password file (mode 0600)
    and update the in-memory password so it takes effect immediately.
    Returns True on success. On any failure returns False and leaves
    both the file and the in-memory password unchanged. The password
    value is never logged."""
    global PANEL_PASSWORD
    tmp = PANEL_PASSWORD_FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(new_password)
        os.chmod(tmp, 0o600)
        os.replace(tmp, PANEL_PASSWORD_FILE)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        return False
    PANEL_PASSWORD = new_password
    return True


def validate_panel_password(value):
    """Validate a candidate new password. Returns the stripped password
    if it is a non-empty string of at most 200 characters, else None."""
    if not isinstance(value, str):
        return None
    pw = value.strip()
    if not pw or len(pw) > PANEL_PASSWORD_MAX_LEN:
        return None
    return pw


# --- HTTP server ----------------------------------------------------------

class DualStackHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bound to :: with IPV6_V6ONLY=0, so one
    socket serves both IPv6 and IPv4 (dual-stack). IPv4 clients
    arrive as IPv4-mapped IPv6 addresses, which BaseHTTPRequestHandler
    handles transparently."""
    address_family = socket.AF_INET6

    def server_bind(self):
        try:
            self.socket.setsockopt(socket.IPPROTO_IPV6,
                                   socket.IPV6_V6ONLY, 0)
        except (AttributeError, OSError):
            pass
        super().server_bind()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # keep the console quiet

    def _require_auth(self):
        """HTTP Basic Auth for the panel password. Returns True if the
        request may proceed. Sends 401 and returns False otherwise.
        When no password is configured, everything passes through."""
        if not PANEL_PASSWORD:
            return True
        auth = self.headers.get("Authorization") or ""
        if auth.startswith("Basic "):
            try:
                decoded = base64.b64decode(
                    auth[6:].strip()).decode("utf-8", "replace")
            except Exception:
                decoded = ""
            if ":" in decoded:
                _, provided = decoded.split(":", 1)
                if hmac.compare_digest(provided, PANEL_PASSWORD):
                    return True
        body = "需要密码".encode("utf-8")
        self.send_response(401)
        self.send_header("WWW-Authenticate",
                         'Basic realm="%s"' % PANEL_AUTH_REALM)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass
        return False

    def _send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self):
        try:
            with open(INDEX_HTML, "rb") as f:
                body = f.read()
        except FileNotFoundError:
            body = b"<h1>index.html not found</h1>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            return {}

    def do_GET(self):
        if not self._require_auth():
            return
        if self.path == "/" or self.path.startswith("/index.html"):
            self._send_html()
            return
        if self.path == "/api/version":
            self._send_json({"version": VERSION})
            return
        if self.path == "/api/time":
            self._send_json(_server_time())
            return
        if self.path == "/api/proxy":
            self._send_json(read_proxy())
            return
        if self.path == "/api/gateway":
            self._send_json(read_gateway())
            return
        if self.path.startswith("/api/nodes"):
            # Subscription URL via query string: ?sub=<url-encoded>
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            sub = (qs.get("sub") or [""])[0]
            if not sub:
                self._send_json({"ok": False, "error": "fetch_failed"})
                return
            self._send_json(fetch_sub_nodes(sub))
            return
        if self.path.startswith("/api/traffic"):
            # Cached traffic (auto-updated every 6h by the background
            # thread). A ?sub= still does a one-off live fetch with the
            # given link (and updates the cache). Without ?sub=, returns
            # the cache, one live fetch if a link is stored but there is
            # no cache yet, or no_subscription if nothing is stored.
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            sub = (qs.get("sub") or [""])[0]
            if sub:
                self._send_json(_fetch_and_cache_traffic(sub))
                return
            self._send_json(get_traffic_cached())
            return
        if self.path.startswith("/api/agh"):
            # Credentials via query string: ?u=admin&p=...
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            user = (qs.get("u") or [""])[0]
            password = (qs.get("p") or [""])[0]
            if not user or not password:
                self._send_json({"error": "agh_auth_failed"})
                return
            self._send_json(read_agh(user, password))
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if not self._require_auth():
            return
        if self.path == "/api/update":
            payload, new_version = do_update()
            self._send_json(payload)
            try:
                self.wfile.flush()
            except Exception:
                pass
            if new_version is not None:
                # Give the response a moment to reach the browser, then
                # replace this process with the freshly downloaded code.
                try:
                    time.sleep(0.5)
                except Exception:
                    pass
                try:
                    os.execv(sys.executable,
                             [sys.executable, os.path.join(BASE_DIR, "server.py")])
                except Exception:
                    pass
            return
        if self.path == "/api/password":
            # Change the panel password. Behind the same auth check as
            # every other /api/* endpoint (checked at the top of
            # do_POST): if a password is set, the caller must already
            # be authenticated with it; if none is set, the panel is
            # open and this sets the first password. GET is not
            # accepted (do_GET has no /api/password branch -> 404).
            data = self._read_json_body()
            new_pw = data.get("new_password")
            if new_pw is None:
                new_pw = data.get("password")
            new_pw = validate_panel_password(new_pw)
            if new_pw is None:
                self._send_json({"ok": False, "error": "bad_password"})
                return
            if not save_panel_password(new_pw):
                self._send_json({"ok": False, "error": "write_failed"})
                return
            self._send_json({"ok": True})
            return
        if self.path == "/api/traffic":
            data = self._read_json_body()
            sub = data.get("sub", "")
            if sub:
                # One-off live fetch with the given link (updates cache).
                self._send_json(_fetch_and_cache_traffic(sub))
                return
            # No link given: return the cached value (never live-fetch).
            self._send_json(get_traffic_cached())
            return
        if self.path == "/api/traffic/save":
            data = self._read_json_body()
            sub = (data.get("sub", "") or "").strip()
            if not sub.startswith(("http://", "https://")):
                self._send_json({"ok": False, "error": "bad_url"})
                return
            try:
                _save_subscription(sub)
            except Exception:
                self._send_json({"ok": False, "error": "bad_url"})
                return
            self._send_json({"ok": True})
            return
        if self.path == "/api/traffic/refresh":
            data = self._read_json_body()
            sub = (data.get("sub", "") or "").strip()
            # Force a live fetch now (stored link if none given) and
            # update the cache.
            self._send_json(_fetch_and_cache_traffic(sub or None))
            return
        if self.path == "/api/agh":
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                data = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                data = {}
            user = data.get("u", "")
            password = data.get("p", "")
            if not user or not password:
                self._send_json({"error": "agh_auth_failed"})
                return
            self._send_json(read_agh(user, password))
            return
        if self.path == "/api/nodes":
            data = self._read_json_body()
            sub = data.get("sub", "")
            if not sub:
                self._send_json({"ok": False, "error": "fetch_failed"})
                return
            self._send_json(fetch_sub_nodes(sub))
            return
        if self.path == "/api/nodes/ping":
            data = self._read_json_body()
            nodes = data.get("nodes")
            if not isinstance(nodes, list) or not nodes:
                self._send_json({"ok": False, "error": "bad_request"})
                return
            self._send_json(ping_nodes(nodes))
            return
        if self.path == "/api/gateway/add":
            data = self._read_json_body()
            self._send_json(gateway_add(data.get("node") or {}))
            return
        if self.path == "/api/gateway/remove":
            data = self._read_json_body()
            self._send_json(gateway_remove(data.get("tag", "")))
            return
        self.send_response(404)
        self.end_headers()


def main():
    load_panel_password()
    start_traffic_thread()
    try:
        server = DualStackHTTPServer(("::", 8080, 0, 0), Handler)
        print("Mi8 dashboard listening on http://[::]:8080 "
              "(dual-stack IPv4+IPv6)")
    except Exception as e:
        print("Dual-stack bind failed (%s); falling back to IPv4-only." % e)
        server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
        print("Mi8 dashboard listening on http://0.0.0.0:8080")
    print("Open http://192.168.5.200:8080 in a browser on the LAN.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
