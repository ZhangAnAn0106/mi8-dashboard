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
  GET /api/speed     -> {"ok": true, "down": <bytes/sec>,
                     "up": <bytes/sec>}: real-time wlan0 throughput
                     (all household traffic crosses wlan0, since the
                     router gateway is the Mi8). Two consecutive reads
                     are compared; the first call after a restart
                     returns 0 and stores the baseline sample.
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
  POST /api/gateway/remove {"tag": "..."} -> remove a node. Any VLESS
                     node can be removed, including the built-in
                     日本-AWS01 / 日本-东京02, except the LAST VLESS node
                     (protected so the gateway always keeps a proxy
                     path); direct/blocked are never removable.

Run on the Mi8 (Termux):
  python3 ~/mi8-dashboard/server.py
Then open http://192.168.5.200:8080 in a browser on the LAN.

Public access (see PUBLIC_ACCESS.md): the server binds dual-stack
(:: port 8080, IPv4+IPv6), so it is reachable on the LAN, via
Tailscale, and on the Mi8's public IPv6. A password file
.panel-password (mode 0600, in this directory) enables password
protection; without the file the panel is open. The password is set
by the user on the Mi8 and is never stored anywhere else. There is
no HTTPS, so the password travels in plaintext.
  GET /login / POST /api/login / POST /api/logout -> session-cookie
                     auth (v1.8.0, replaces the browser's native Basic
                     Auth popup). A successful login sets an HttpOnly
                     mi8_session cookie; sessions live only in memory
                     (a restart logs everyone out). /api/* without a
                     valid session returns 401 {"ok": false, "error":
                     "unauthorized"}; page loads redirect (302) to
                     /login. POST /api/password still works behind the
                     session check and keeps the caller's session valid.
  GET /api/gateway  -> also returns selection {"mode": "auto"|"manual",
                     "tag": <tag or null>}.
  POST /api/gateway/select {"tag": "..."} -> pin the gateway to one
                     node (balancer + observatory selectors become
                     just that tag). POST /api/gateway/auto -> restore
                     automatic balancing over all VLESS nodes. The
                     selection is recorded in gateway-selection.json.
                     gateway_add respects a manual pin (new nodes do
                     not join the selectors); gateway_remove of the
                     pinned node falls back to auto. POST
                     /api/gateway/restart -> restart the gateway Xray
                     (same su path). POST /api/agh/restart -> restart
                     AdGuard Home (kill the process and its keep-alive
                     loop, then start a fresh agh.sh).
  GET /api/balancer -> current observatory probeInterval + balancer
                     strategy. POST /api/balancer {"probe_interval":
                     "30s", "strategy": "leastPing"|"leastLoad"|
                     "random"} -> set both (leastLoad scores nodes by
                     latency AND connection count), validate with
                     xray -test, then restart the gateway.
  GET /api/routing  -> panel routing rules + VLESS node tags.
  POST /api/routing/add {"domain": "...", "action": "direct"|"proxy"|
                     "block"|"node", "node_tag": "..."} -> add a
                     domain rule (domain:<d> matches the domain and
                     its subdomains). POST /api/routing/remove
                     {"id": "..."} -> remove one. POST /api/routing/edit
                     {"id": "...", "domain": "...", "action": "...",
                     "node_tag": "..."} -> edit one rule by id (keeps
                     its id and category). POST /api/routing/optimize
                     -> one-click optimize of the existing rules:
                     drop duplicates, drop rules shadowed by an
                     explicit built-in domain rule, flip Steam/Akamai
                     from proxy/node to direct, and re-point rules
                     pinned to a deleted node at the balancer. Panel rules carry
                     "panel_rule": true (ignored by Xray), sit after
                     the built-in rules and before the catch-all, and
                     are persisted in panel-routing.json.
  POST /api/routing/fetch {"url": "..."} -> download a rules file
                     (JSON list / {"rules": [...]} / one rule per
                     line as domain,action[,node_tag], English or
                     Chinese action labels) and bulk-import it in one
                     validated write + one restart, skipping
                     duplicates and invalid lines. The source URL is
                     saved in routing-source.txt (mode 0600).
                     POST /api/routing/refetch -> re-fetch the saved
                     source. GET /api/routing also reports
                     "source_url".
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
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.14.0"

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
# Restarting AGH means killing the AdGuardHome process AND its
# keep-alive loop, waiting a moment, then starting a fresh agh.sh
# (the same command setup-agh-proxy.sh prints). AGH takes a few
# seconds to come back; the caller reports only whether the command
# ran, and the panel refreshes the AGH section afterwards.
AGH_RESTART_CMD = os.environ.get(
    "MI8_AGH_RESTART",
    "su -c 'pkill -f AdGuardHome; pkill -f \"service.d/agh.sh\"; sleep 1; sh /data/adb/service.d/agh.sh'")
# --- gw.log parsing -------------------------------------------------------

TS_RE = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})")
SRC_RE = re.compile(r"from (\d+\.\d+\.\d+\.\d+):\d+")
LOG_DOMAIN_RE = re.compile(r"tcp:([A-Za-z0-9_.\-]+):\d+")
IP_RE = re.compile(r"tcp:(\d+\.\d+\.\d+\.\d+):\d+")


def _node_match_list(cfg):
    """(match_string, tag) pairs for mapping a gw.log line to the VLESS
    node that carried it. Match strings are the node's hostname, its
    first two labels, and (when long enough) its first label — longest
    first, so the most specific match wins. Falls back to the two
    built-in nodes when the config cannot be read, so old behaviour
    is preserved."""
    pairs = []
    if cfg is not None:
        for ob in cfg.get("outbounds") or []:
            if not isinstance(ob, dict) or ob.get("protocol") != "vless":
                continue
            tag = ob.get("tag") or ""
            addr, _port = _outbound_addr_port(ob)
            if not tag or not addr:
                continue
            host = str(addr).split(":")[0].lower()
            labels = [x for x in host.split(".") if x]
            cands = set()
            if host:
                cands.add(host)
            if len(labels) >= 2:
                cands.add(".".join(labels[:2]))
            if labels and len(labels[0]) >= 6:
                cands.add(labels[0])
            for c in cands:
                pairs.append((c, tag))
    if not pairs:
        pairs = [("pq.aws48", "日本-AWS01"), ("unamecf", "日本-东京02")]
    pairs.sort(key=lambda p: -len(p[0]))
    return pairs


def _node_proto_label(ob):
    """Human proto label for a VLESS outbound, e.g. VLESS + Reality."""
    net = ""
    sec = ""
    try:
        ss = ob.get("streamSettings") or {}
        net = str(ss.get("network") or "")
        sec = str(ss.get("security") or "")
    except Exception:
        pass
    parts = ["VLESS"]
    if net and net != "tcp":
        parts.append(net.upper())
    if sec == "reality":
        parts.append("Reality")
    elif sec == "tls":
        parts.append("TLS")
    elif sec and sec != "none":
        parts.append(sec.upper())
    return " + ".join(parts)


def parse_log_line(line, node_matches=None):
    """Parse one gw.log line into a connection entry, or None if not useful.
    node_matches is the (match_string, tag) list from _node_match_list;
    without it the two built-in nodes are matched by their old
    hard-coded substrings."""
    m = TS_RE.search(line)
    ts = m.group(1) if m else ""
    src = ""
    sm = SRC_RE.search(line)
    if sm:
        src = sm.group(1)

    # Outbound tunneling lines: most informative (domain + exit node).
    if "tunneling request" in line:
        dm = LOG_DOMAIN_RE.search(line)
        domain = dm.group(1) if dm else ""
        route = "日本"
        matched = False
        if node_matches:
            for ms, tag in node_matches:
                if ms and ms in line:
                    route = tag
                    matched = True
                    break
        if not matched:
            if "pq.aws48" in line:
                route = "日本-AWS01"
            elif "unamecf" in line:
                route = "日本-东京02"
        if not domain:
            return None
        return {"time": ts, "src": src, "domain": domain, "route": route}

    # Dispatcher detour lines: domain + route.
    if "taking detour" in line:
        dm = LOG_DOMAIN_RE.search(line)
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
    """Return proxy status + recent connections parsed from gw.log.
    Nodes, route matching and counts are all dynamic: they come from
    the gateway config's VLESS outbounds, so a node added from the
    panel shows up here instead of being lumped under 日本."""
    running = probe_xray()
    cfg = _load_gw_config()
    node_matches = _node_match_list(cfg)
    nodes = []
    if cfg is not None:
        for ob in cfg.get("outbounds") or []:
            if not isinstance(ob, dict) or ob.get("protocol") != "vless":
                continue
            addr, port = _outbound_addr_port(ob)
            if not addr:
                continue
            nodes.append({"tag": ob.get("tag", ""),
                          "host": addr + (":" + str(port) if port else ""),
                          "proto": _node_proto_label(ob)})
    if not nodes:
        nodes = NODES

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
            e = parse_log_line(line, node_matches)
        except Exception:
            e = None
        if e is not None:
            entries.append(e)
            if len(entries) >= 30:
                break
    entries.reverse()

    # Dynamic counts: 直连 and 拦截 always present; every other route
    # (node tags, or 日本 for unmatched proxy traffic) accumulates.
    counts = {"直连": 0, "拦截": 0}
    for e in entries:
        counts[e["route"]] = counts.get(e["route"], 0) + 1
    last_activity = ""
    for line in reversed(lines):
        m = TS_RE.search(line)
        if m:
            last_activity = m.group(1)
            break
    return {
        "xray_running": running,
        "nodes": nodes,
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


# --- Real-time speed ------------------------------------------------------
# Reads /proc/net/dev for wlan0 (the interface all household traffic
# crosses, since the router gateway is the Mi8) and reports the current
# receive/transmit rate. Two consecutive reads are compared; the last
# sample is kept in memory, so the first call after a restart returns 0.
_SPEED_LAST = {"t": 0.0, "rx": 0, "tx": 0}
_SPEED_LOCK = threading.Lock()


def _read_wlan0_bytes():
    """Return (rx_bytes, tx_bytes) for wlan0 from /proc/net/dev, or None."""
    try:
        with open("/proc/net/dev", "r") as f:
            for line in f:
                if line.strip().startswith("wlan0:"):
                    parts = line.split(":", 1)[1].split()
                    return int(parts[0]), int(parts[8])
    except Exception:
        return None
    return None


def read_speed():
    """Current wlan0 throughput in bytes/sec: {"ok": true, "down": B/s, "up": B/s}."""
    now = time.time()
    cur = _read_wlan0_bytes()
    if cur is None:
        return {"ok": False, "error": "no_wlan0"}
    rx, tx = cur
    with _SPEED_LOCK:
        last = _SPEED_LAST
        if last["t"] > 0 and now > last["t"]:
            dt = now - last["t"]
            down = max(0.0, (rx - last["rx"]) / dt) if rx >= last["rx"] else 0.0
            up = max(0.0, (tx - last["tx"]) / dt) if tx >= last["tx"] else 0.0
        else:
            down = 0.0
            up = 0.0
        _SPEED_LAST["t"] = now
        _SPEED_LAST["rx"] = rx
        _SPEED_LAST["tx"] = tx
    return {"ok": True, "down": down, "up": up}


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


def restart_agh():
    """Restart AdGuard Home via AGH_RESTART_CMD. Returns the usual
    restarted/restart_cmd payload. Never blocks waiting for AGH to
    come back — the panel refreshes the AGH section afterwards."""
    import subprocess
    try:
        r = subprocess.run(AGH_RESTART_CMD, shell=True,
                           capture_output=True, text=True, timeout=20)
        ok = r.returncode == 0
    except Exception:
        ok = False
    payload = {"ok": True, "restarted": ok}
    if not ok:
        payload["restart_cmd"] = AGH_RESTART_CMD
    return payload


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
            "custom": _load_custom_tags(),
            "selection": _load_gateway_selection(cfg)}


# Balancer tuning (v1.9.0): the panel can change the observatory probe
# interval and the balancer strategy directly, no Termux script needed.
BALANCER_BASELINE = "150ms"
BALANCER_EXPECTED = 10
BALANCER_STRATEGIES = ("leastPing", "leastLoad", "random")


def read_balancer():
    """Current observatory probe interval + balancer strategy."""
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    obs = cfg.get("observatory") or {}
    strategy = "leastPing"
    routing = cfg.get("routing") or {}
    for b in routing.get("balancers") or []:
        if isinstance(b, dict):
            s = b.get("strategy") or {}
            if isinstance(s, dict) and s.get("type"):
                strategy = s.get("type")
            break
    return {"ok": True, "probe_interval": obs.get("probeInterval", ""),
            "strategy": strategy}


def update_balancer(probe_interval, strategy):
    """Set the observatory probe interval and the balancer strategy.
    leastLoad scores each node by latency AND current connection count,
    so traffic spreads instead of piling onto the lowest-ping node.
    Validates with the real xray before replacing the live config,
    then restarts the gateway."""
    import re
    if not isinstance(probe_interval, str) or not re.match(r"^\d+[sm]$", probe_interval):
        return {"ok": False, "error": "bad_request"}
    num = int(probe_interval[:-1])
    secs = num if probe_interval[-1] == "s" else num * 60
    if secs < 10 or secs > 600:
        return {"ok": False, "error": "bad_request"}
    if strategy not in BALANCER_STRATEGIES:
        return {"ok": False, "error": "bad_request"}
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    obs = cfg.get("observatory")
    if not isinstance(obs, dict):
        return {"ok": False, "error": "bad_request"}
    obs["probeInterval"] = probe_interval
    routing = cfg.get("routing") or {}
    balancers = routing.get("balancers") or []
    if not balancers:
        return {"ok": False, "error": "bad_request"}
    for b in balancers:
        if not isinstance(b, dict):
            continue
        selector = b.get("selector") or []
        n = len(selector) if selector else 2
        if strategy == "leastLoad":
            b["strategy"] = {"type": "leastLoad", "settings": {
                "cost": 0,
                "baselines": [BALANCER_BASELINE] * n,
                "expected": BALANCER_EXPECTED}}
        elif strategy == "leastPing":
            b["strategy"] = {"type": "leastPing"}
        else:
            b["strategy"] = {"type": "random"}
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    restarted = _restart_gateway()
    payload = {"ok": True, "probe_interval": probe_interval,
               "strategy": strategy, "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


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
    # If the gateway is pinned to one node (manual mode), a newly added
    # node must NOT join the balancer selectors — that would break the
    # pin. It is still added as an outbound and tracked as custom.
    if _load_gateway_selection(cfg)["mode"] == "auto":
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
    """Remove a node from the gateway config and restart it.
    Built-in nodes can be removed too (v1.9.1), but the LAST VLESS
    node is protected so the gateway always keeps a proxy path, and
    the direct/blocked built-in outbounds are never removable."""
    if not isinstance(tag, str) or not tag:
        return {"ok": False, "error": "not_found"}
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    vless_tags = _vless_tags(cfg)
    if tag not in vless_tags:
        return {"ok": False, "error": "protected"}
    if len(vless_tags) <= 1:
        return {"ok": False, "error": "last_vless"}
    # Capture the selection BEFORE touching the selectors: if this tag
    # is the pinned one, removing it must fall back to auto balancing
    # over the remaining VLESS nodes.
    sel = _load_gateway_selection(cfg)
    was_pinned = (sel["mode"] == "manual" and sel["tag"] == tag)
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
    if was_pinned:
        _set_selectors(cfg, _vless_tags(cfg))
        _save_gateway_selection({"mode": "auto", "tag": None})
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    _save_custom_tags([t for t in _load_custom_tags() if t != tag])
    restarted = _restart_gateway()
    payload = {"ok": True, "tag": tag, "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


# --- Gateway node selection (manual pin / auto) ---------------------------
# The gateway normally balances across all VLESS nodes with leastPing.
# The panel can pin it to a single node (manual) or restore automatic
# balancing. The selection is recorded in gateway-selection.json so the
# panel can show it and so gateway_add/remove know whether a new node
# should join the balancer selectors.
GATEWAY_SELECTION_FILE = os.environ.get(
    "MI8_GW_SELECTION", os.path.join(BASE_DIR, "gateway-selection.json"))


def _vless_tags(cfg):
    """Tags of all VLESS outbounds (the gateway's proxy nodes)."""
    tags = []
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("protocol") == "vless":
            t = ob.get("tag")
            if t and t not in tags:
                tags.append(str(t))
    return tags


def _set_selectors(cfg, tags):
    """Set every balancer selector and observatory selector to tags."""
    for sel in _balancer_selectors(cfg):
        sel[:] = list(tags)
    for sel in _observatory_selectors(cfg):
        sel[:] = list(tags)


def _load_gateway_selection(cfg=None):
    """Current selection. The file is the source of truth; if it is
    missing, infer it from the config (a single-tag balancer selector
    means manual, anything else means auto)."""
    try:
        with open(GATEWAY_SELECTION_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and data.get("mode") in ("auto", "manual"):
            return {"mode": data["mode"],
                    "tag": data.get("tag") if data["mode"] == "manual" else None}
    except Exception:
        pass
    if cfg is not None:
        sels = _balancer_selectors(cfg)
        if sels and len(sels[0]) == 1:
            return {"mode": "manual", "tag": sels[0][0]}
    return {"mode": "auto", "tag": None}


def _save_gateway_selection(sel):
    try:
        with open(GATEWAY_SELECTION_FILE, "w", encoding="utf-8") as f:
            json.dump(sel, f, ensure_ascii=False)
        return True
    except Exception:
        return False


def gateway_select(tag):
    """Pin the gateway to one node: balancer + observatory selectors
    become just that tag. Returns the usual restarted/restart_cmd
    payload."""
    if not isinstance(tag, str) or not tag:
        return {"ok": False, "error": "not_found"}
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    existing = {str(o.get("tag")) for o in cfg.get("outbounds") or []
                if isinstance(o, dict)}
    if tag not in existing:
        return {"ok": False, "error": "not_found"}
    _set_selectors(cfg, [tag])
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    _save_gateway_selection({"mode": "manual", "tag": tag})
    restarted = _restart_gateway()
    payload = {"ok": True, "tag": tag, "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


def gateway_auto():
    """Restore automatic balancing across all VLESS nodes."""
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    tags = _vless_tags(cfg)
    _set_selectors(cfg, tags)
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    _save_gateway_selection({"mode": "auto", "tag": None})
    restarted = _restart_gateway()
    payload = {"ok": True, "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


# --- Panel routing (split) rules ------------------------------------------
# Custom routing rules managed from the panel. Each panel rule is a
# field rule in routing.rules carrying the marker "panel_rule": true
# (Xray ignores unknown keys in a rule — verified with xray -test on
# v26.11.9). Panel rules are inserted AFTER the built-in rules and
# BEFORE the final catch-all balancer rule, so built-ins keep priority
# and the panel rules beat the catch-all. The rule list is also
# persisted in panel-routing.json (the source of truth for display
# and recovery); routing.rules in the config is rebuilt from it on
# every add/remove.
PANEL_ROUTING_FILE = os.environ.get(
    "MI8_PANEL_ROUTING", os.path.join(BASE_DIR, "panel-routing.json"))
ROUTING_ACTIONS = ("direct", "proxy", "block", "node")
DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$")


def _load_panel_rules(cfg=None):
    """Panel rules from panel-routing.json. If the file is missing,
    reconstruct from the panel-marked rules in the config."""
    try:
        with open(PANEL_ROUTING_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return [r for r in data if isinstance(r, dict)]
    except Exception:
        pass
    rules = []
    if cfg is not None:
        routing = cfg.get("routing") or {}
        for r in routing.get("rules") or []:
            if not isinstance(r, dict) or not r.get("panel_rule"):
                continue
            domains = r.get("domain") or []
            if not domains:
                continue
            d = str(domains[0])
            if d.startswith("domain:"):
                d = d[len("domain:"):]
            action = "proxy"
            node_tag = None
            if r.get("outboundTag") == "direct":
                action = "direct"
            elif r.get("outboundTag") == "blocked":
                action = "block"
            elif r.get("balancerTag") == "balancer":
                action = "proxy"
            elif r.get("outboundTag"):
                action = "node"
                node_tag = r.get("outboundTag")
            import hashlib
            rid = "r" + hashlib.md5(d.encode("utf-8")).hexdigest()[:10]
            rule = {"id": rid, "domain": d, "action": action}
            if node_tag:
                rule["node_tag"] = node_tag
            rules.append(rule)
    return rules


def _save_panel_rules(rules):
    try:
        with open(PANEL_ROUTING_FILE, "w", encoding="utf-8") as f:
            json.dump(rules, f, ensure_ascii=False)
        return True
    except Exception:
        return False


def _build_panel_xray_rule(rule):
    """Map a panel rule to its Xray routing-rule dict. The domain is
    written as domain:<d>, which in Xray matches the domain AND its
    subdomains."""
    base = {"type": "field", "domain": ["domain:" + rule["domain"]],
            "panel_rule": True}
    if rule["action"] == "direct":
        base["outboundTag"] = "direct"
    elif rule["action"] == "block":
        base["outboundTag"] = "blocked"
    elif rule["action"] == "proxy":
        base["balancerTag"] = "balancer"
    elif rule["action"] == "node":
        base["outboundTag"] = rule["node_tag"]
    return base


def _rebuild_panel_rules_in_config(cfg, panel_rules):
    """Drop every panel-marked rule from routing.rules, then insert the
    current panel rules right before the catch-all balancer rule (so
    they sit after the built-ins and before the catch-all)."""
    routing = cfg.setdefault("routing", {})
    rules = routing.get("rules") or []
    rules = [r for r in rules
             if not (isinstance(r, dict) and r.get("panel_rule"))]
    xray_rules = [_build_panel_xray_rule(r) for r in panel_rules]
    # Find the catch-all: the rule that hands traffic to the balancer.
    idx = None
    for i, r in enumerate(rules):
        if isinstance(r, dict) and r.get("balancerTag") == "balancer":
            idx = i
            break
    if idx is None:
        rules.extend(xray_rules)
    else:
        rules[idx:idx] = xray_rules
    routing["rules"] = rules


def _validate_domain(domain):
    """Bare hostname, no wildcards, max 253 chars. Returns the
    lowercased domain or None."""
    if not isinstance(domain, str):
        return None
    d = domain.strip().lower()
    if not d or len(d) > 253:
        return None
    if not DOMAIN_RE.match(d):
        return None
    return d


def read_routing():
    """Panel routing rules + the VLESS node tags for the node dropdown."""
    cfg = _load_gw_config()
    rules = _load_panel_rules(cfg)
    nodes = _vless_tags(cfg) if cfg is not None else []
    return {"ok": True, "rules": rules, "nodes": nodes,
            "source_url": _load_routing_source()}


def routing_add(domain, action, node_tag):
    """Add one panel routing rule. Returns the usual restarted payload.
    Hand-added rules go under the 自定义 category."""
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    rule = _validate_parsed_rule(domain, action, node_tag, _vless_tags(cfg), "自定义")
    if rule is None:
        return {"ok": False, "error": "bad_request"}
    rules = _load_panel_rules(cfg)
    for r in rules:
        if str(r.get("domain", "")).lower() == rule["domain"]:
            return {"ok": False, "error": "duplicate"}
    rules.append(rule)
    _rebuild_panel_rules_in_config(cfg, rules)
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    _save_panel_rules(rules)
    restarted = _restart_gateway()
    payload = {"ok": True, "rule": rule, "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


def routing_remove(rule_id):
    """Remove one panel routing rule by id."""
    if not isinstance(rule_id, str) or not rule_id:
        return {"ok": False, "error": "not_found"}
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    rules = _load_panel_rules(cfg)
    kept = [r for r in rules if r.get("id") != rule_id]
    if len(kept) == len(rules):
        return {"ok": False, "error": "not_found"}
    _rebuild_panel_rules_in_config(cfg, kept)
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    _save_panel_rules(kept)
    restarted = _restart_gateway()
    payload = {"ok": True, "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


def routing_edit(rule_id, domain, action, node_tag):
    """Edit one panel routing rule by id. The rule keeps its id and
    category; only the domain, action and node_tag change. The new
    domain must not collide with another rule."""
    if not isinstance(rule_id, str) or not rule_id:
        return {"ok": False, "error": "not_found"}
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    rules = _load_panel_rules(cfg)
    idx = None
    for i, r in enumerate(rules):
        if r.get("id") == rule_id:
            idx = i
            break
    if idx is None:
        return {"ok": False, "error": "not_found"}
    new_rule = _validate_parsed_rule(domain, action, node_tag,
                                     _vless_tags(cfg),
                                     rules[idx].get("category"))
    if new_rule is None:
        return {"ok": False, "error": "bad_request"}
    for i, r in enumerate(rules):
        if i != idx and str(r.get("domain", "")).lower() == new_rule["domain"]:
            return {"ok": False, "error": "duplicate"}
    new_rule["id"] = rule_id
    rules[idx] = new_rule
    _rebuild_panel_rules_in_config(cfg, rules)
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    _save_panel_rules(rules)
    restarted = _restart_gateway()
    payload = {"ok": True, "rule": new_rule, "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


# Domains that must go direct: Steam is rate-limited / blocked when it
# comes from a shared datacenter (Japan node) IP, and its downloads
# also use Akamai CDN. If a panel rule sends one of these via the
# proxy (or pins it to a node), the optimizer flips it to direct.
DIRECT_ONLY_DOMAINS = {
    "steampowered.com", "steamcommunity.com", "steamstatic.com",
    "steamcontent.com", "steamusercontent.com",
    "akamaihd.net", "akamaized.net",
}


def _builtin_domain_set(cfg):
    """Domains covered by explicit built-in domain rules — the ones
    that sit before panel rules in the config, so a panel rule for
    the same domain never takes effect. Returns {domain:
    subdomain_ok}: True for domain:/bare entries (they match
    subdomains) and False for full: entries (exact match only).
    regexp:/keyword: entries are skipped. geosite rules are skipped
    (no domain list)."""
    domains = {}
    routing = cfg.get("routing") or {}
    for r in routing.get("rules") or []:
        if not isinstance(r, dict):
            continue
        if r.get("panel_rule"):
            break
        for d in r.get("domain") or []:
            if not isinstance(d, str):
                continue
            d = d.strip().lower()
            if d.startswith("domain:"):
                domains[d[len("domain:"):]] = True
            elif d.startswith("full:"):
                domains[d[len("full:"):]] = False
            elif d.startswith(("regexp:", "keyword:")):
                continue
            elif d:
                # A bare domain: Xray treats it as a subdomain match.
                domains[d] = True
    return domains


def routing_optimize():
    """One-click optimize of the existing panel rules. Checks, in
    order: (1) duplicate domains (keep the first); (2) rules shadowed
    by an explicit built-in domain rule (they never take effect);
    (3) Steam/Akamai domains sent via proxy/node (flip to direct);
    (4) rules pinned to a node that no longer exists (flip to the
    balancer). Rewrites the config + restarts the gateway only when
    something changed."""
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    rules = _load_panel_rules(cfg)
    vless_tags = set(_vless_tags(cfg))
    builtin = _builtin_domain_set(cfg)

    removed_duplicates = 0
    removed_shadowed = 0
    flipped_steam = 0
    fixed_node = 0

    # 1. Deduplicate (keep first).
    seen = set()
    kept = []
    for r in rules:
        d = str(r.get("domain", "")).lower()
        if d in seen:
            removed_duplicates += 1
            continue
        seen.add(d)
        kept.append(r)
    rules = kept

    # 2. Drop rules shadowed by an explicit built-in domain rule.
    def _is_shadowed(domain):
        for b, sub_ok in builtin.items():
            if domain == b:
                return True
            if sub_ok and domain.endswith("." + b):
                return True
        return False
    kept = []
    for r in rules:
        if _is_shadowed(str(r.get("domain", "")).lower()):
            removed_shadowed += 1
            continue
        kept.append(r)
    rules = kept

    # 3+4. Fix actions in place.
    for r in rules:
        d = str(r.get("domain", "")).lower()
        if d in DIRECT_ONLY_DOMAINS and r.get("action") in ("proxy", "node"):
            r["action"] = "direct"
            r.pop("node_tag", None)
            flipped_steam += 1
        elif r.get("action") == "node" and r.get("node_tag") not in vless_tags:
            r["action"] = "proxy"
            r.pop("node_tag", None)
            fixed_node += 1

    total = removed_duplicates + removed_shadowed + flipped_steam + fixed_node
    if total == 0:
        return {"ok": True, "removed_duplicates": 0, "removed_shadowed": 0,
                "flipped_steam": 0, "fixed_node": 0, "total": 0,
                "note": "no_changes", "restarted": False}
    _rebuild_panel_rules_in_config(cfg, rules)
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    _save_panel_rules(rules)
    restarted = _restart_gateway()
    payload = {"ok": True, "removed_duplicates": removed_duplicates,
               "removed_shadowed": removed_shadowed,
               "flipped_steam": flipped_steam, "fixed_node": fixed_node,
               "total": total, "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


# --- Routing rules from the cloud -----------------------------------------
# Bulk-import panel routing rules from a rules file hosted somewhere
# (e.g. a GitHub raw URL). The file may be JSON — a list of rule
# objects, or {"rules": [...]} — or plain text, one rule per line as
# domain,action[,node_tag]. Text actions accept the English words or
# the Chinese labels. The source URL is saved in routing-source.txt
# (mode 0600) on every successful fetch, so it can be re-fetched
# later. The URL is never logged.
ROUTING_SOURCE_FILE = os.environ.get(
    "MI8_ROUTING_SOURCE", os.path.join(BASE_DIR, "routing-source.txt"))
ROUTING_FETCH_UA = "Mi8-Dashboard/1.0"
ROUTING_ACTION_CN = {"\u76f4\u8fde": "direct", "\u8d70\u4ee3\u7406": "proxy",
                     "\u62e6\u622a": "block", "\u6307\u5b9a\u8282\u70b9": "node"}


def _load_routing_source():
    """Read the saved rules-file URL, or "" if none/invalid."""
    try:
        with open(ROUTING_SOURCE_FILE, "r", encoding="utf-8") as f:
            url = f.read().strip()
        return url if url.startswith(("http://", "https://")) else ""
    except Exception:
        return ""


def _save_routing_source(url):
    """Save the rules-file URL (owner-only, mode 0600)."""
    try:
        with open(ROUTING_SOURCE_FILE, "w", encoding="utf-8") as f:
            f.write(url.strip() + "\n")
        try:
            os.chmod(ROUTING_SOURCE_FILE, 0o600)
        except Exception:
            pass
        return True
    except Exception:
        return False


def _clean_category(cat):
    """Sanitize a routing-rule category label (max 20 chars)."""
    if not isinstance(cat, str):
        return None
    c = cat.strip()
    if not c or len(c) > 20:
        return None
    return c


def _parse_category_header(line):
    """Extract a category from a '# ===== NAME =====' section header
    (e.g. '# ===== AI 服务 → 走代理 =====' -> 'AI 服务').
    Returns None for non-header comment lines."""
    if "=====" not in line:
        return None
    s = line.lstrip("#").strip().strip("=").strip()
    for sep in ("→", "(", "（"):
        if sep in s:
            s = s.split(sep, 1)[0]
    return s.strip() or None


def _validate_parsed_rule(domain, action, node_tag, vless_tags, category=None):
    """Validate one parsed rule with the same rules as routing_add
    (domain, action, and node_tag when action is node). Accepts the
    Chinese action labels as well as the English ones. Returns the
    normalized rule dict, or None if invalid."""
    action = ROUTING_ACTION_CN.get(action, action)
    d = _validate_domain(domain)
    if d is None or action not in ROUTING_ACTIONS:
        return None
    if action == "node":
        if not isinstance(node_tag, str) or not node_tag:
            return None
        if node_tag not in vless_tags:
            return None
    rule = {"id": "r" + secrets.token_hex(6), "domain": d, "action": action}
    if action == "node":
        rule["node_tag"] = node_tag
    cat = _clean_category(category)
    if cat:
        rule["category"] = cat
    return rule


def _parse_rules_body(body):
    """Parse a rules file body into raw (domain, action, node_tag,
    category) tuples. JSON first (a list of rule objects, or
    {"rules": [...]} — each item may carry a "category"), then plain
    text (one rule per line: domain,action[,node_tag]; blank lines and
    # comments ignored; '# ===== NAME =====' section headers set the
    category for the rules that follow; Chinese action labels
    accepted). A line or item that is not a rule at all is kept as an
    invalid entry so the caller can count it."""
    text = body.decode("utf-8", errors="replace")
    try:
        data = json.loads(text)
    except Exception:
        data = None
    raw = None
    if isinstance(data, list):
        raw = data
    elif isinstance(data, dict) and isinstance(data.get("rules"), list):
        raw = data["rules"]
    if raw is not None:
        out = []
        for item in raw:
            if not isinstance(item, dict):
                out.append((None, "", None, None))
                continue
            out.append((item.get("domain"), item.get("action"),
                        item.get("node_tag"), item.get("category")))
        return out
    out = []
    category = None
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            header = _parse_category_header(line)
            if header:
                category = header
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            out.append((line, "", None, None))
            continue
        domain, action = parts[0], parts[1]
        node_tag = parts[2] if len(parts) > 2 else None
        out.append((domain, ROUTING_ACTION_CN.get(action, action), node_tag, category))
    return out


def _apply_routing_import(parsed):
    """Apply parsed rules in ONE validated write + ONE restart.
    Returns the counts payload. Zero new rules means no config
    rewrite and no restart (note: no_new_rules) — but a re-import
    still refreshes the category of existing rules, so the panel
    grouping stays current even when nothing is added."""
    cfg = _load_gw_config()
    if cfg is None:
        return {"ok": False, "error": "config_unreadable"}
    vless_tags = _vless_tags(cfg)
    rules = _load_panel_rules(cfg)
    existing = {str(r.get("domain", "")).lower(): r for r in rules}
    added = 0
    updated = 0
    skipped_duplicate = 0
    skipped_invalid = 0
    new_rules = []
    for domain, action, node_tag, category in parsed:
        rule = _validate_parsed_rule(domain, action, node_tag, vless_tags, category)
        if rule is None:
            skipped_invalid += 1
            continue
        old = existing.get(rule["domain"])
        if old is not None:
            skipped_duplicate += 1
            cat = rule.get("category")
            if cat and old.get("category") != cat:
                old["category"] = cat
                updated += 1
            continue
        existing[rule["domain"]] = rule
        new_rules.append(rule)
        added += 1
    if added == 0 and updated == 0:
        return {"ok": True, "added": 0,
                "skipped_duplicate": skipped_duplicate,
                "skipped_invalid": skipped_invalid,
                "restarted": False, "note": "no_new_rules"}
    if updated and not added:
        _save_panel_rules(rules)
        return {"ok": True, "added": 0, "updated": updated,
                "skipped_duplicate": skipped_duplicate,
                "skipped_invalid": skipped_invalid,
                "restarted": False, "note": "categories_updated"}
    rules.extend(new_rules)
    _rebuild_panel_rules_in_config(cfg, rules)
    ok, detail = _write_gw_config_validated(cfg)
    if not ok:
        return {"ok": False, "error": "config_invalid", "detail": detail}
    _save_panel_rules(rules)
    restarted = _restart_gateway()
    payload = {"ok": True, "added": added, "updated": updated,
               "skipped_duplicate": skipped_duplicate,
               "skipped_invalid": skipped_invalid,
               "restarted": restarted}
    if not restarted:
        payload["restart_cmd"] = GW_RESTART_CMD
    return payload


def routing_fetch(url):
    """Fetch a rules file from url and bulk-import its rules. The
    source URL is saved on every successful fetch (even when zero new
    rules were added); it is not saved on bad_url/fetch_failed."""
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        return {"ok": False, "error": "bad_url"}
    try:
        with _open_url(url, {"User-Agent": ROUTING_FETCH_UA}, 15) as resp:
            body = resp.read()
    except Exception:
        return {"ok": False, "error": "fetch_failed"}
    parsed = _parse_rules_body(body)
    payload = _apply_routing_import(parsed)
    _save_routing_source(url)
    return payload


def routing_refetch():
    """Re-fetch the saved rules-file source URL."""
    url = _load_routing_source()
    if not url:
        return {"ok": False, "error": "no_source"}
    return routing_fetch(url)


# --- Panel password (session-cookie auth since v1.8.0) ----------------------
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


# --- Panel sessions (cookie auth) -----------------------------------------
# v1.8.0 replaced the browser's native HTTP Basic Auth popup with a
# proper login page (GET /login) and a session cookie. The password
# source is unchanged (.panel-password, read once at startup). Sessions
# live only in memory: restarting the panel logs everyone out. The
# session token is a cryptographically random 32-byte hex string and
# is never logged. There is no HTTPS, so the cookie travels in
# plaintext — same limitation as the password itself.
SESSION_COOKIE = "mi8_session"
SESSIONS = set()
SESSIONS_LOCK = threading.Lock()


def _new_session_token():
    """Create a random session token and register it as valid."""
    token = secrets.token_hex(32)
    with SESSIONS_LOCK:
        SESSIONS.add(token)
    return token


def _drop_session(token):
    """Invalidate one session token (logout)."""
    if not token:
        return
    with SESSIONS_LOCK:
        SESSIONS.discard(token)


def _session_token_from_request(handler):
    """Return the mi8_session cookie value if it names a valid session,
    else None."""
    cookie = handler.headers.get("Cookie") or ""
    for part in cookie.split(";"):
        part = part.strip()
        if part.startswith(SESSION_COOKIE + "="):
            token = part[len(SESSION_COOKIE) + 1:].strip()
            if token:
                with SESSIONS_LOCK:
                    if token in SESSIONS:
                        return token
    return None


# Standalone login page (same violet night theme as the panel, Chinese).
# Served at GET /login; posts the password to POST /api/login.
LOGIN_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>登录 · 小米8 监控面板</title>
<script>try{var t=localStorage.getItem("mi8-theme");if(t==="light"||t==="dark")document.documentElement.setAttribute("data-theme",t);}catch(e){}</script>
<style>
  * { box-sizing: border-box; }
  :root { --accent: #a78bfa; --accent-deep: #7c3aed; --accent-rgb: 167, 139, 250; }
  html[data-theme="light"] { --accent: #7c3aed; --accent-deep: #6d28d9; --accent-rgb: 124, 58, 237; }
  @keyframes fadeUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
  @keyframes barGlow { 0%, 100% { box-shadow: 0 0 0 rgba(var(--accent-rgb), 0); } 50% { box-shadow: 0 0 12px rgba(var(--accent-rgb), .55); } }
  @keyframes errShake { 0%, 100% { transform: translateX(0); } 25% { transform: translateX(-4px); } 75% { transform: translateX(4px); } }
  @keyframes bgDrift { 0%, 100% { background-position: 0% 0%; } 50% { background-position: 100% 100%; } }
  body { margin: 0; font-family: -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; background: #0c0e1d; background-image: radial-gradient(600px 400px at 20% 10%, rgba(var(--accent-rgb), .14), transparent 60%), radial-gradient(500px 350px at 85% 90%, rgba(96, 165, 250, .10), transparent 60%); background-size: 120% 120%; animation: bgDrift 18s ease-in-out infinite; color: #e8eaf6; font-size: 15px; line-height: 1.5; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 16px; overflow: hidden; }
  /* Floating background orbs (follow the accent color) */
  .orb { position: fixed; border-radius: 50%; filter: blur(70px); pointer-events: none; z-index: 0; }
  .orb1 { width: 340px; height: 340px; left: -80px; top: -60px; background: rgba(var(--accent-rgb), .45); animation: orbFloat1 16s ease-in-out infinite; }
  .orb2 { width: 300px; height: 300px; right: -60px; bottom: -40px; background: rgba(96, 165, 250, .35); animation: orbFloat2 20s ease-in-out infinite; }
  @keyframes orbFloat1 { 0%, 100% { transform: translate(0, 0) scale(1); } 50% { transform: translate(60px, 90px) scale(1.15); } }
  @keyframes orbFloat2 { 0%, 100% { transform: translate(0, 0) scale(1.1); } 50% { transform: translate(-70px, -80px) scale(.95); } }
  html[data-theme="light"] .orb1 { background: rgba(var(--accent-rgb), .32); }
  html[data-theme="light"] .orb2 { background: rgba(96, 165, 250, .26); }
  .card { width: 100%; max-width: 380px; background: rgba(23, 27, 49, .78); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); border: 1px solid #2d3454; border-radius: 20px; padding: 28px 24px 22px; box-shadow: 0 10px 30px rgba(0, 0, 0, .45); animation: fadeUp .45s ease-out both; position: relative; z-index: 1; }
  .bar { width: 48px; height: 4px; border-radius: 2px; background: linear-gradient(90deg, var(--accent), var(--accent-deep)); margin-bottom: 16px; animation: barGlow 2.4s ease-in-out infinite; }
  h1 { margin: 0 0 6px; font-size: 22px; font-weight: 700; letter-spacing: .5px; }
  p.sub { margin: 0 0 20px; font-size: 13px; color: #94a3b8; }
  input[type="password"] { width: 100%; border: 1px solid #2d3454; border-radius: 10px; padding: 11px 12px; font-size: 15px; background: #1f2542; color: #e8eaf6; margin-bottom: 12px; transition: border-color .2s ease, box-shadow .2s ease; }
  input[type="password"]:focus { border-color: var(--accent); outline: none; box-shadow: 0 0 0 2px rgba(var(--accent-rgb), .3); }
  button { width: 100%; border: 1px solid transparent; background: linear-gradient(135deg, var(--accent), var(--accent-deep)); color: #fff; font-weight: 600; border-radius: 10px; padding: 11px 12px; font-size: 15px; cursor: pointer; transition: background .2s ease, border-color .2s ease, transform .12s ease, box-shadow .2s ease; }
  button:hover { filter: brightness(1.12); border-color: transparent; transform: translateY(-1px); box-shadow: 0 4px 14px rgba(var(--accent-rgb), .35); }
  button:active { transform: scale(.98); }
  button:disabled { opacity: .5; cursor: default; transform: none; box-shadow: none; }
  .err { color: #f87171; background: rgba(248, 113, 113, .15); border-radius: 8px; padding: 8px 10px; font-size: 13px; margin-top: 12px; display: none; animation: errShake .3s ease; }
  .foot { margin-top: 18px; font-size: 12px; color: #64748b; text-align: center; }
  .linklike { width: auto; background: none; border: none; color: var(--accent); font-size: 12px; padding: 0; text-decoration: underline; cursor: pointer; }
  .linklike:hover { background: none; border-color: transparent; transform: none; box-shadow: none; }
  html[data-theme="light"] body { background: #eef0fb; background-image: radial-gradient(600px 400px at 20% 10%, rgba(var(--accent-rgb), .28), transparent 60%), radial-gradient(500px 350px at 85% 90%, rgba(96, 165, 250, .22), transparent 60%); color: #1e2238; }
  html[data-theme="light"] .card { background: rgba(255, 255, 255, .8); border-color: rgba(30, 30, 60, .13); box-shadow: 0 10px 30px rgba(80, 70, 160, .16); }
  html[data-theme="light"] p.sub { color: #6b7194; }
  html[data-theme="light"] input[type="password"] { background: rgba(255, 255, 255, .7); border-color: rgba(30, 30, 60, .16); color: #1e2238; }
  html[data-theme="light"] .foot { color: #8a90ad; }
  @media (max-width: 420px) {
    .card { padding: 24px 18px 20px; }
    h1 { font-size: 20px; }
  }
  @media (prefers-reduced-motion: reduce) {
    * { animation: none !important; transition: none !important; }
  }
</style>
</head>
<body>
<div class="orb orb1"></div>
<div class="orb orb2"></div>
<div class="card">
  <div class="bar"></div>
  <h1>小米8 监控面板</h1>
  <p class="sub">请输入面板密码登录。</p>
  <input type="password" id="pw" autocomplete="current-password" placeholder="面板密码" autofocus>
  <button id="loginBtn">登录</button>
  <div class="err" id="err"></div>
  <div class="foot">仅供家庭内网 / 授权访问使用 · <button class="linklike" id="themeBtn" type="button">浅色模式</button></div>
</div>
<script>
(function () {
  var THEME_KEY = "mi8-theme";
  function applyTheme(t) {
    document.documentElement.setAttribute("data-theme", t);
    var tb = document.getElementById("themeBtn");
    if (tb) tb.textContent = (t === "light") ? "深色模式" : "浅色模式";
  }
  function hexToRgb(hex) {
    var h = String(hex || "").replace("#", "");
    if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
    var n = parseInt(h, 16);
    if (isNaN(n) || h.length !== 6) return null;
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }
  function shadeHex(hex, amt) {
    var rgb = hexToRgb(hex);
    if (!rgb) return hex;
    var out = rgb.map(function (c) {
      var v = amt >= 0 ? c + (255 - c) * amt : c * (1 + amt);
      return Math.round(Math.max(0, Math.min(255, v)));
    });
    return "#" + out.map(function (c) { return ("0" + c.toString(16)).slice(-2); }).join("");
  }
  function applyAccent(hex) {
    var root = document.documentElement;
    if (!hex) return;
    var light = root.getAttribute("data-theme") === "light";
    var acc = light ? shadeHex(hex, -0.25) : hex;
    var deep = shadeHex(hex, light ? -0.38 : -0.18);
    var rgb = hexToRgb(acc);
    root.style.setProperty("--accent", acc);
    root.style.setProperty("--accent-deep", deep);
    if (rgb) root.style.setProperty("--accent-rgb", rgb.join(", "));
  }
  (function initTheme() {
    var t = "dark";
    try { var s = localStorage.getItem(THEME_KEY); if (s === "light" || s === "dark") t = s; } catch (e) {}
    applyTheme(t);
    try { var a = localStorage.getItem("mi8-accent"); if (a) applyAccent(a.toLowerCase()); } catch (e) {}
  })();
  document.getElementById("themeBtn").addEventListener("click", function () {
    var cur = document.documentElement.getAttribute("data-theme") || "dark";
    var next = (cur === "light") ? "dark" : "light";
    try { localStorage.setItem(THEME_KEY, next); } catch (e) {}
    applyTheme(next);
  });
  var pw = document.getElementById("pw");
  var btn = document.getElementById("loginBtn");
  var err = document.getElementById("err");
  function doLogin() {
    var v = pw.value;
    if (!v) { err.style.display = "block"; err.textContent = "请先输入密码。"; return; }
    btn.disabled = true;
    btn.textContent = "登录中…";
    err.style.display = "none";
    fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: v })
    }).then(function (r) { return r.json(); }).then(function (d) {
      if (d && d.ok) {
        window.location.href = "/";
      } else {
        btn.disabled = false;
        btn.textContent = "登录";
        err.style.display = "block";
        err.textContent = "密码不对，请重试。";
        pw.value = "";
        pw.focus();
      }
    }).catch(function () {
      btn.disabled = false;
      btn.textContent = "登录";
      err.style.display = "block";
      err.textContent = "连不上本机面板接口，请刷新页面重试。";
    });
  }
  btn.addEventListener("click", doLogin);
  pw.addEventListener("keydown", function (e) { if (e.key === "Enter") doLogin(); });
})();
</script>
</body>
</html>
"""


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
        """Session-cookie auth for the panel password. Returns True if
        the request may proceed. When no password is configured,
        everything passes through (open panel). Otherwise the request
        must carry a valid mi8_session cookie. For /api/* requests a
        missing/invalid session gets 401 JSON; for page loads it gets
        a 302 redirect to /login. The login/logout endpoints are
        handled before this check and are never blocked by it."""
        if not PANEL_PASSWORD:
            return True
        if _session_token_from_request(self) is not None:
            return True
        if self.path.startswith("/api/"):
            self._send_json({"ok": False, "error": "unauthorized"}, code=401)
        else:
            self._send_redirect("/login")
        return False

    def _send_redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_login_html(self):
        body = LOGIN_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, obj, code=200, extra=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra:
            for name, value in extra:
                self.send_header(name, value)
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
        if self.path == "/login" or self.path.startswith("/login?"):
            # Login page. If no password is set, or the visitor is
            # already logged in, the login page is pointless — send
            # them straight to the panel.
            if not PANEL_PASSWORD or _session_token_from_request(self) is not None:
                self._send_redirect("/")
                return
            self._send_login_html()
            return
        if not self._require_auth():
            return
        if self.path == "/" or self.path.startswith("/index.html"):
            self._send_html()
            return
        if self.path == "/api/version":
            self._send_json({"version": VERSION,
                             "auth": bool(PANEL_PASSWORD)})
            return
        if self.path == "/api/time":
            self._send_json(_server_time())
            return
        if self.path == "/api/speed":
            self._send_json(read_speed())
            return
        if self.path == "/api/proxy":
            self._send_json(read_proxy())
            return
        if self.path == "/api/gateway":
            self._send_json(read_gateway())
            return
        if self.path == "/api/balancer":
            self._send_json(read_balancer())
            return
        if self.path == "/api/routing":
            self._send_json(read_routing())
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
        if self.path == "/api/login":
            # Log in: check the password, mint a session cookie.
            # Never log the password or the token.
            data = self._read_json_body()
            provided = data.get("password", "")
            if not PANEL_PASSWORD:
                # No password configured — the panel is open; login is
                # a no-op success (the login page redirects away anyway).
                self._send_json({"ok": True})
                return
            if (isinstance(provided, str)
                    and hmac.compare_digest(provided, PANEL_PASSWORD)):
                token = _new_session_token()
                cookie = ("%s=%s; HttpOnly; Path=/; SameSite=Lax"
                          % (SESSION_COOKIE, token))
                self._send_json({"ok": True},
                                extra=[("Set-Cookie", cookie)])
            else:
                self._send_json({"ok": False, "error": "bad_password"})
            return
        if self.path == "/api/logout":
            # Log out: drop this session and clear the cookie.
            _drop_session(_session_token_from_request(self))
            clear = ("%s=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"
                     % SESSION_COOKIE)
            self._send_json({"ok": True}, extra=[("Set-Cookie", clear)])
            return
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
        if self.path == "/api/gateway/select":
            data = self._read_json_body()
            self._send_json(gateway_select(data.get("tag", "")))
            return
        if self.path == "/api/gateway/auto":
            self._send_json(gateway_auto())
            return
        if self.path == "/api/gateway/restart":
            restarted = _restart_gateway()
            payload = {"ok": True, "restarted": restarted}
            if not restarted:
                payload["restart_cmd"] = GW_RESTART_CMD
            self._send_json(payload)
            return
        if self.path == "/api/balancer":
            data = self._read_json_body()
            self._send_json(update_balancer(data.get("probe_interval", ""),
                                            data.get("strategy", "")))
            return
        if self.path == "/api/agh/restart":
            self._send_json(restart_agh())
            return
        if self.path == "/api/routing/add":
            data = self._read_json_body()
            self._send_json(routing_add(data.get("domain", ""),
                                        data.get("action", ""),
                                        data.get("node_tag", "")))
            return
        if self.path == "/api/routing/remove":
            data = self._read_json_body()
            self._send_json(routing_remove(data.get("id", "")))
            return
        if self.path == "/api/routing/edit":
            data = self._read_json_body()
            self._send_json(routing_edit(data.get("id", ""),
                                         data.get("domain", ""),
                                         data.get("action", ""),
                                         data.get("node_tag", "")))
            return
        if self.path == "/api/routing/optimize":
            self._send_json(routing_optimize())
            return
        if self.path == "/api/routing/fetch":
            data = self._read_json_body()
            self._send_json(routing_fetch(data.get("url", "")))
            return
        if self.path == "/api/routing/refetch":
            self._send_json(routing_refetch())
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
