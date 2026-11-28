#!/system/bin/sh
# cloudflared Tunnel keep-alive (service.d, runs as root at boot).
# Fix 2026-11-28: export HOME to the Termux home so cloudflared finds
# ~/.cloudflared/cert.pem and ~/.cloudflared/config.yml. Without it,
# cloudflared run as root looks in root's home and exits at once with
# "Cannot determine default origin certificate path", and the loop spins
# forever without ever bringing the tunnel up (Error 1033).
while [ "$(getprop sys.boot_completed)" != "1" ]; do sleep 5; done
sleep 30
export HOME=/data/data/com.termux/files/home
export SSL_CERT_FILE=/data/data/com.termux/files/usr/etc/tls/cert.pem
export https_proxy=http://127.0.0.1:12347
export HTTPS_PROXY=http://127.0.0.1:12347
while true; do
if ! pgrep -f "cloudflare[d].*tunnel run" >/dev/null 2>&1; then
/data/data/com.termux/files/home/cloudflared tunnel run mi8-panel >> /data/data/com.termux/files/home/cloudflared.log 2>&1 &
fi
sleep 30
done
