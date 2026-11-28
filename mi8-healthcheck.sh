#!/bin/sh
# mi8-healthcheck.sh — comprehensive Mi8 health check.
# Checks: system resources (+memory >90% warning), core processes,
# keep-alive loops (the safety net — a dead loop means no auto-restart),
# listening ports, gateway (config test, iptables, ip_forward, oom
# protection incl. panel/cloudflared), AGH (process + live DNS query +
# config flags), panel HTTP, Cloudflare Tunnel (log + end-to-end URL),
# autostart scripts, DDNS AAAA, certificates.
# Read-only: it changes nothing, only reports.
# Run as root: su -c 'sh /data/data/com.termux/files/home/mi8-healthcheck.sh'
# NOTE: root's PATH lacks Termux bin, so python3 would not be found.
# Export it up front so the python-based DNS tests can run.
export PATH=/data/data/com.termux/files/usr/bin:/system/bin:/system/xbin:$PATH

PASS=0
FAIL=0
ok() { echo "[OK] $1"; PASS=$((PASS+1)); }
fail() { echo "[FAIL] $1"; FAIL=$((FAIL+1)); }
info() { echo "[INFO] $1"; }
warn() { echo "[WARN] $1"; }

HOME_DIR=/data/data/com.termux/files/home
XRAY=$HOME_DIR/xray/xray
GWCFG=$HOME_DIR/xray/config-gw.json
GWLOG=$HOME_DIR/xray/gw.log
PANEL_DIR=$HOME_DIR/mi8-dashboard
CLOUDFLARED_LOG=$HOME_DIR/cloudflared.log

echo "=== Mi8 health check: $(date '+%Y-%m-%d %H:%M:%S') ==="
echo ""

# ---------- System ----------
echo "--- System ---"
info "uptime: $(uptime 2>/dev/null)"
info "loadavg: $(cat /proc/loadavg 2>/dev/null)"
if command -v free >/dev/null 2>&1; then
  MEM_LINE=$(free -m 2>/dev/null | awk 'NR==2{printf "%d %d %d", $3, $2, $3*100/$2}')
  MEM_USED=$(echo "$MEM_LINE" | cut -d' ' -f1)
  MEM_TOTAL=$(echo "$MEM_LINE" | cut -d' ' -f2)
  MEM_PCT=$(echo "$MEM_LINE" | cut -d' ' -f3)
  info "memory: $MEM_USED/$MEM_TOTAL MB used ($MEM_PCT%)"
  if [ "$MEM_PCT" -gt 90 ]; then
    warn "memory usage very high: $MEM_PCT% (unprotected processes may be killed)"
  fi
fi
info "disk /data: $(df -h /data 2>/dev/null | awk 'NR==2{print $4" free of "$2}')"
if [ -f /sys/class/power_supply/battery/capacity ]; then
  info "battery: $(cat /sys/class/power_supply/battery/capacity 2>/dev/null)% ($(cat /sys/class/power_supply/battery/status 2>/dev/null))"
fi
for z in /sys/class/thermal/thermal_zone0/temp; do
  if [ -f "$z" ]; then info "thermal_zone0: $(( $(cat "$z" 2>/dev/null) / 1000 )) C"; break; fi
done
echo ""

# ---------- Processes ----------
echo "--- Processes ---"
if [ -n "$(pgrep -f AdGuardHome 2>/dev/null)" ]; then
  ok "AdGuardHome running (pid $(pgrep -f AdGuardHome 2>/dev/null | head -1))"
else
  fail "AdGuardHome NOT running"
fi
# Gateway Xray — exactly 1. Use config-g[w] so pgrep never counts itself.
N=$(pgrep -f "xray.*config-g[w]" 2>/dev/null | wc -l)
if [ "$N" = "1" ]; then
  ok "gateway Xray: exactly 1 instance"
else
  fail "gateway Xray instances: $N (expected 1)"
fi
if [ -n "$(pgrep -f "mi8-dashboard/server.py" 2>/dev/null)" ]; then
  ok "mi8-dashboard running"
else
  fail "mi8-dashboard NOT running"
fi
if [ -n "$(pgrep -f cloudflared 2>/dev/null)" ]; then
  ok "cloudflared running"
else
  fail "cloudflared NOT running"
fi
if [ -n "$(pgrep -f "mi8-memory-reserve" 2>/dev/null)" ]; then
  ok "mi8-mem-watch running (mi8-memory-reserve watch)"
else
  warn "mi8-mem-watch not running (memory protection may lapse)"
fi
echo ""

# ---------- Listening ports ----------
echo "--- Listening ports ---"
for spec in "53:AGH DNS" "12346:gateway Xray" "12347:gateway local HTTP proxy" "8080:mi8-dashboard" "18080:AGH admin"; do
  port=${spec%%:*}; name=${spec#*:}
  if ss -tln 2>/dev/null | grep -q ":$port "; then
    ok "port $port ($name) listening"
  else
    fail "port $port ($name) NOT listening"
  fi
done
echo ""

# ---------- Keep-alive loops ----------
# The service.d scripts run a while-true loop that restarts their service.
# If a loop itself is dead, the service has no safety net — this is how the
# Tunnel died on 2026-11-28 and stayed dead until a manual restart.
# (mi8-mem-watch.sh is only a boot launcher, no persistent loop to check;
# its worker is already checked in Processes.)
echo "--- Keep-alive loops ---"
for spec in "service.d/gateway.sh:gateway loop" "service.d/cloudflared-tunnel.sh:cloudflared loop" "service.d/mi8-dashboard.sh:panel loop" "service.d/agh.sh:AGH loop"; do
  pat=${spec%%:*}; name=${spec#*:}
  if [ -n "$(pgrep -f "$pat" 2>/dev/null)" ]; then
    ok "$name running"
  else
    fail "$name NOT running (service will not auto-restart)"
  fi
done
echo ""

# ---------- Gateway ----------
echo "--- Gateway ---"
if [ -x "$XRAY" ] && [ -f "$GWCFG" ]; then
  if "$XRAY" -test -config "$GWCFG" 2>&1 | grep -q "Configuration OK"; then
    ok "xray -test: Configuration OK"
  else
    fail "xray -test failed (see output above)"
  fi
else
  fail "xray binary or config-gw.json missing"
fi
if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ]; then
  ok "ip_forward=1"
else
  fail "ip_forward != 1"
fi
if iptables -t nat -L PREROUTING -n 2>/dev/null | grep -q "REDIRECT.*12346"; then
  ok "iptables REDIRECT to 12346 present"
else
  fail "iptables REDIRECT to 12346 missing"
fi
if iptables -t nat -L PREROUTING -n 2>/dev/null | grep -q "dpt:853"; then
  ok "iptables TCP 853 RETURN present (DoT bypass)"
else
  fail "iptables TCP 853 RETURN missing"
fi
if iptables -t nat -L POSTROUTING -n 2>/dev/null | grep -qi "MASQUERADE"; then
  ok "iptables MASQUERADE present"
else
  fail "iptables MASQUERADE missing"
fi
if iptables -t nat -L PREROUTING -n 2>/dev/null | grep -qi "mac-source"; then
  warn "MAC bypass rules still present in PREROUTING (expected 0, tablets use static IP 5.1)"
else
  ok "no MAC bypass rules in PREROUTING (tablets use static IP 5.1)"
fi
for p in $(pgrep -f AdGuardHome 2>/dev/null); do
  adj=$(cat "/proc/$p/oom_score_adj" 2>/dev/null)
  if [ "$adj" = "-1000" ]; then ok "AdGuardHome oom_score_adj=-1000"; else warn "AdGuardHome oom_score_adj=$adj (expected -1000)"; fi
done
for p in $(pgrep -f "xray.*config-g[w]" 2>/dev/null); do
  adj=$(cat "/proc/$p/oom_score_adj" 2>/dev/null)
  if [ "$adj" = "-1000" ]; then ok "gateway Xray oom_score_adj=-1000"; else warn "gateway Xray oom_score_adj=$adj (expected -1000)"; fi
done
# Panel and cloudflared have no oom protection yet (unlike AGH/Xray), so
# they can be killed under memory pressure. Report it so the fragility
# is visible; the fix is to add them to mi8-memory-reserve.sh.
for p in $(pgrep -f "mi8-dashboard/server.py" 2>/dev/null); do
  adj=$(cat "/proc/$p/oom_score_adj" 2>/dev/null)
  if [ "$adj" = "-1000" ]; then ok "mi8-dashboard oom_score_adj=-1000"; else warn "mi8-dashboard oom_score_adj=$adj (not protected, may be killed under memory pressure)"; fi
done
for p in $(pgrep -f "cloudflare[d].*tunnel run" 2>/dev/null); do
  adj=$(cat "/proc/$p/oom_score_adj" 2>/dev/null)
  if [ "$adj" = "-1000" ]; then ok "cloudflared oom_score_adj=-1000"; else warn "cloudflared oom_score_adj=$adj (not protected, may be killed under memory pressure)"; fi
done
if [ -f "$GWLOG" ]; then
  if tail -50 "$GWLOG" 2>/dev/null | grep -qi "fatal\|panic"; then
    warn "gw.log tail contains fatal/panic"
  else
    ok "gw.log tail: no fatal/panic in last 50 lines"
  fi
fi
echo ""

# ---------- AdGuard Home ----------
echo "--- AdGuard Home ---"
# NOTE: do NOT use python3 -c with inline \x escapes here: /system/bin/sh
# mangles them and AGH never answers. Use a quoted heredoc so the bytes
# reach python untouched. Try localhost first, then the LAN IP.
AGH_OK=$(python3 2>/dev/null <<'PYEOF'
import socket
def test(server):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(5)
        q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05baidu\x03com\x00\x00\x01\x00\x01'
        s.sendto(q, (server, 53))
        d, _ = s.recvfrom(512)
        return len(d) > 12
    except Exception:
        return False
print('ok' if (test('127.0.0.1') or test('192.168.5.200')) else 'fail')
PYEOF
)
if [ "$AGH_OK" = "ok" ]; then
  ok "AGH answers DNS query for baidu.com"
else
  fail "AGH did not answer DNS query for baidu.com"
fi
AGHCFG=""
for c in "$HOME_DIR/AdGuardHome.yaml" "$HOME_DIR/.config/AdGuardHome/AdGuardHome.yaml" "$HOME_DIR/AdGuardHome/AdGuardHome.yaml"; do
  [ -f "$c" ] && AGHCFG="$c" && break
done
if [ -n "$AGHCFG" ]; then
  info "AGH config: $AGHCFG"
  if awk '/^ *dhcp:/{in_dhcp=1; next} /^[^ ]/{in_dhcp=0} in_dhcp && /enabled:[[:space:]]*false/{found=1; exit} END{exit !found}' "$AGHCFG" 2>/dev/null; then ok "AGH dhcp.enabled=false"; else warn "AGH dhcp.enabled not confirmed false"; fi
  if grep -q "parental_enabled: false" "$AGHCFG" 2>/dev/null; then ok "AGH parental_enabled=false"; else warn "AGH parental_enabled not false"; fi
  if grep -q "safebrowsing_enabled: false" "$AGHCFG" 2>/dev/null; then ok "AGH safebrowsing_enabled=false"; else warn "AGH safebrowsing_enabled not false"; fi
else
  warn "AGH config file not found in known paths (skipped flag checks)"
fi
echo ""

# ---------- Panel ----------
echo "--- Panel ---"
if command -v curl >/dev/null 2>&1; then
  code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 http://127.0.0.1:8080/login 2>/dev/null)
  if [ "$code" = "200" ]; then ok "panel /login returns HTTP 200"; else fail "panel /login HTTP $code (expected 200)"; fi
  ver=$(curl -s --max-time 5 http://127.0.0.1:8080/api/version 2>/dev/null)
  info "panel /api/version: $ver"
else
  warn "curl not found, skipped panel HTTP check"
fi
echo ""

# ---------- Cloudflare Tunnel ----------
echo "--- Cloudflare Tunnel ---"
if [ -f "$HOME_DIR/.cloudflared/config.yml" ]; then
  ok "cloudflared config.yml exists"
else
  fail "cloudflared config.yml missing"
fi
if [ -f "$CLOUDFLARED_LOG" ]; then
  if grep -q "Registered tunnel connection" "$CLOUDFLARED_LOG" 2>/dev/null; then
    ok "cloudflared log shows registered tunnel connection"
  else
    warn "cloudflared log has no 'Registered tunnel connection'"
    if tail -20 "$CLOUDFLARED_LOG" 2>/dev/null | grep -qi "error\|failed"; then
      warn "cloudflared log tail contains error/failed"
    fi
  fi
else
  warn "cloudflared.log not found"
fi
# End-to-end Tunnel check: reach the public panel URL via the gateway
# local proxy. 200/302 means the Tunnel path works; 1033 means the
# Tunnel is not resolved (cloudflared down); 502 means the panel is not
# responding through the Tunnel.
if command -v curl >/dev/null 2>&1; then
  TUN_CODE=$(https_proxy=http://127.0.0.1:12347 curl -s -o /dev/null -w "%{http_code}" --max-time 10 https://panel.0106.us.ci 2>/dev/null)
  if [ "$TUN_CODE" = "200" ] || [ "$TUN_CODE" = "302" ]; then
    ok "Tunnel URL https://panel.0106.us.ci reachable (HTTP $TUN_CODE)"
  elif [ "$TUN_CODE" = "1033" ]; then
    fail "Tunnel URL returns 1033 (tunnel not resolved - cloudflared down?)"
  elif [ "$TUN_CODE" = "502" ]; then
    fail "Tunnel URL returns 502 (panel not responding via tunnel)"
  elif [ -z "$TUN_CODE" ]; then
    warn "Tunnel URL check timed out / no response (may be transient)"
  else
    warn "Tunnel URL returns HTTP $TUN_CODE (expected 200/302)"
  fi
else
  warn "curl not found, skipped Tunnel URL check"
fi
echo ""

# ---------- Autostart scripts ----------
echo "--- Autostart scripts (/data/adb/service.d) ---"
for f in agh.sh gateway.sh mi8-mem-watch.sh mi8-dashboard.sh cloudflared-tunnel.sh ddns-aaaa.sh agh-5am.sh; do
  p="/data/adb/service.d/$f"
  if [ -x "$p" ]; then
    ok "$f present + executable"
  elif [ -f "$p" ]; then
    warn "$f present but NOT executable"
  else
    fail "$f missing"
  fi
done
if [ -f "$HOME_DIR/restart-gw.sh" ]; then
  # An ACTIVE (non-comment) bare pkill means the old version. The fixed
  # version mentions pkill only in a comment, so strip comment lines first.
  if grep -v "^[[:space:]]*#" "$HOME_DIR/restart-gw.sh" | grep -q 'pkill -f "config-gw.json"'; then
    warn "restart-gw.sh contains an ACTIVE bare pkill (old version)"
  elif grep -q "PATTERN=" "$HOME_DIR/restart-gw.sh"; then
    ok "restart-gw.sh is the fixed version (PID kill, no bare pkill)"
  else
    warn "restart-gw.sh version unclear"
  fi
else
  fail "restart-gw.sh missing"
fi
echo ""

# ---------- DDNS / IPv6 ----------
echo "--- DDNS / IPv6 ---"
# wlan0 usually has two global 240e addresses: a temporary privacy address
# and the stable EUI-64 address that DDNS points to. List all of them and
# identify the stable (non-temporary) one.
IPV6_ALL=$(ip -6 addr show wlan0 2>/dev/null | awk '/inet6 240e/ {print $2}' | cut -d/ -f1)
IPV6_STABLE=$(ip -6 addr show wlan0 2>/dev/null | awk '/inet6 240e/ && !/temporary/ {print $2}' | cut -d/ -f1 | head -1)
info "Mi8 IPv6 (wlan0, 240e): $(echo $IPV6_ALL | tr '\n' ' ')"
info "Mi8 stable IPv6 (non-temporary): ${IPV6_STABLE:-not found}"
# Resolve via AGH on the LAN IP: the Mi8 system resolver is broken (it
# points at 127.0.0.1, which AGH does not bind), so getaddrinfo fails.
RESOLVED=$(python3 2>/dev/null <<'PYEOF'
import socket, struct
h = 'dns.1006.ccwu.cc'
q = b'\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b''.join(bytes([len(p)]) + p.encode() for p in h.split('.')) + b'\x00\x00\x1c\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.sendto(q, ('192.168.5.200', 53))
d, _ = s.recvfrom(2048)
o = 12
while d[o] != 0:
    o += 1 + d[o]
o += 5
n = struct.unpack('>H', d[6:8])[0]
r = ''
for _ in range(n):
    if d[o] & 0xC0 == 0xC0:
        o += 2
    else:
        while d[o] != 0:
            o += 1 + d[o]
        o += 1
    typ, cls, ttl, rdlen = struct.unpack('>HHIH', d[o:o+10])
    o += 10
    if typ == 28 and rdlen == 16:
        r = socket.inet_ntop(socket.AF_INET6, d[o:o+16])
        break
    o += rdlen
print(r)
PYEOF
)
info "dns.1006.ccwu.cc -> ${RESOLVED:-unresolved}"
if [ -n "$RESOLVED" ] && [ -n "$IPV6_ALL" ]; then
  if echo "$IPV6_ALL" | grep -qx "$RESOLVED"; then
    ok "DDNS AAAA matches one of the Mi8 IPv6 addresses ($RESOLVED)"
  else
    warn "DDNS AAAA ($RESOLVED) matches none of the Mi8 IPv6 addresses"
  fi
elif [ -z "$RESOLVED" ]; then
  warn "could not resolve dns.1006.ccwu.cc via AGH (192.168.5.200)"
fi
echo ""

# ---------- Certificates ----------
echo "--- Certificates ---"
OPENSSL_BIN="/data/data/com.termux/files/usr/bin/openssl"
[ -x "$OPENSSL_BIN" ] || OPENSSL_BIN="openssl"
if [ -f "$HOME_DIR/.acme.sh/dns.1006.ccwu.cc_ecc/dns.1006.ccwu.cc.cer" ]; then
  info "ZeroSSL cert: $($OPENSSL_BIN x509 -in "$HOME_DIR/.acme.sh/dns.1006.ccwu.cc_ecc/dns.1006.ccwu.cc.cer" -noout -enddate 2>/dev/null)"
else
  warn "ZeroSSL cert file not found at expected path"
fi
echo ""

echo "=== Summary: PASS=$PASS FAIL=$FAIL ==="
if [ "$FAIL" = "0" ]; then
  echo "All checks passed."
else
  echo "There are $FAIL failing check(s) above — see [FAIL] lines."
fi
