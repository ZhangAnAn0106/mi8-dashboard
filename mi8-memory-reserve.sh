#!/system/bin/sh
# ============================================================
# 小米8 内存保留脚本 mi8-memory-reserve.sh
# 目标：把运行内存优先留给广告拦截（AdGuard Home）、代理（网关 Xray）、
#       监控面板（mi8-dashboard）和 Cloudflare Tunnel（cloudflared）。
#       面板与 Tunnel 原先没有防杀保护，内存一紧就可能被系统杀掉，
#       2026-11-28 起一并保护。
# 注意：3x-ui 面板已于 2026-11-27 18:20 由她下令删除，只剩 AGH + 手动网关 Xray。
# 设备：小米8，骁龙845，Android 14 客制 ROM，GKI 内核，ReSukiSU root，Termux
# 用法（在小米8 Termux 里，用 root 跑）：
#   一次性：su -c "sh /data/data/com.termux/files/home/mi8-memory-reserve.sh"
#   常驻看门狗：su -c "sh /data/data/com.termux/files/home/mi8-memory-reserve.sh watch"
#   看门狗用 nohup 放后台，见同目录 mi8-memory-reserve.md 的开机自启一节。
# 注意：重启后 sysctl 和 oom_score_adj 会失效，需要重跑或走开机自启。
# 本脚本不卸载、不停用任何应用，只调保护和内核参数，随时可还原。
# ============================================================

export PATH=/data/data/com.termux/files/usr/bin:/system/bin:/system/xbin:$PATH

PROTECT_ADJ=-1000
WATCH_INTERVAL=60

if [ "$(id -u)" != "0" ]; then
    echo "[错误] 需要 root 权限，请用 su 跑这个脚本。"
    exit 1
fi

protect_one() {
    _pids=$(pgrep -f "$1" 2>/dev/null)
    if [ -z "$_pids" ]; then
        echo "[跳过] $2 未在运行，watch 模式会在它启动后自动补上"
        return 0
    fi
    for _pid in $_pids; do
        if [ -w "/proc/$_pid/oom_score_adj" ]; then
            echo "$PROTECT_ADJ" > "/proc/$_pid/oom_score_adj" 2>/dev/null
            _now=$(cat "/proc/$_pid/oom_score_adj" 2>/dev/null)
            echo "[保护] $2 PID=$_pid oom_score_adj=$_now"
        else
            echo "[失败] $2 PID=$_pid 写不进 oom_score_adj"
        fi
    done
}

protect_all() {
    echo "=== 保护关键进程（oom_score_adj=$PROTECT_ADJ，LMK 绝不杀）==="
    protect_one "AdGuardHome" "AdGuard Home 广告拦截"
    protect_one "xray" "Xray 网关版"
    protect_one "mi8-dashboard/server.py" "mi8-dashboard 面板"
    protect_one "cloudflare[d].*tunnel run" "cloudflared Tunnel"
    echo "=== 保护完成 ==="
}

tune_vm() {
    echo "=== 调整内核内存参数 ==="
    if [ -w /proc/sys/vm/min_free_kbytes ]; then
        echo 65536 > /proc/sys/vm/min_free_kbytes 2>/dev/null
        echo "[设置] vm.min_free_kbytes=$(cat /proc/sys/vm/min_free_kbytes) KB，约 64MB"
    else
        echo "[跳过] 写不进 vm.min_free_kbytes"
    fi
    sync
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null
    echo "[清理] 已清一次 page cache"
    echo "=== 内核参数完成 ==="
}

tune_lmk() {
    echo "=== 检查内核 LMK minfree ==="
    if [ -f /sys/module/lowmemorykiller/parameters/minfree ]; then
        echo "[发现] 内核 LMK 存在，当前 minfree=$(cat /sys/module/lowmemorykiller/parameters/minfree)"
        echo "18432,23040,27648,32256,65536,98304" > /sys/module/lowmemorykiller/parameters/minfree 2>/dev/null
        echo "[设置] minfree 已改为 $(cat /sys/module/lowmemorykiller/parameters/minfree)"
    else
        echo "[跳过] 没有内核 LMK，GKI 内核正常现象，内存清理交给用户态 lmkd"
        echo "       关键进程靠 oom_score_adj 保护，不用调 minfree"
    fi
    echo "=== LMK 检查完成 ==="
}

tune_phantom() {
    echo "=== 关闭幻影进程杀手，保护 Termux 子进程 ==="
    if command -v settings >/dev/null 2>&1; then
        settings put global settings_enable_monitor_phantom_procs false 2>/dev/null
        _v=$(settings get global settings_enable_monitor_phantom_procs 2>/dev/null)
        echo "[设置] settings_enable_monitor_phantom_procs=$_v，应为 false"
    else
        echo "[跳过] 没有 settings 命令"
    fi
    if command -v device_config >/dev/null 2>&1; then
        device_config put activity_manager max_phantom_processes 2147483647 2>/dev/null
        _v2=$(device_config get activity_manager max_phantom_processes 2>/dev/null)
        echo "[设置] max_phantom_processes=$_v2，应为 2147483647"
    else
        echo "[跳过] 没有 device_config 命令"
    fi
    echo "提示：如果上面两条都改不动，改走开发者选项手动开停用子进程限制。"
    echo "=== 幻影进程杀手设置完成 ==="
}

show_mem() {
    echo "=== 当前内存 ==="
    free -m 2>/dev/null || grep -E "MemTotal|MemFree|MemAvailable|Buffers|Cached" /proc/meminfo
    echo "--- 关键进程 ---"
    for _pid in $(pgrep -f "AdGuardHome" 2>/dev/null) $(pgrep -f "xray" 2>/dev/null) $(pgrep -f "mi8-dashboard/server.py" 2>/dev/null) $(pgrep -f "cloudflare[d].*tunnel run" 2>/dev/null); do
        _name=$(tr "\0" " " < "/proc/$_pid/cmdline" 2>/dev/null | cut -c1-60)
        _rss=$(grep VmRSS "/proc/$_pid/status" 2>/dev/null)
        _adj=$(cat "/proc/$_pid/oom_score_adj" 2>/dev/null)
        echo "PID=$_pid adj=$_adj $_rss | $_name"
    done
    echo "=== 内存现状打印完毕 ==="
}

echo "########## 小米8 内存保留脚本 ##########"
echo "时间：$(date)"
show_mem
protect_all
tune_vm
tune_lmk
tune_phantom
show_mem

if [ "$1" = "watch" ]; then
    echo "########## 已进入 watch 常驻模式，每 ${WATCH_INTERVAL} 秒重新保护一次 ##########"
    echo "退出方法：kill 掉这个脚本的进程，或重启手机。"
    while true; do
        sleep "$WATCH_INTERVAL"
        protect_all
    done
fi

echo "########## 完成 ##########"
echo "一次性模式已跑完。oom_score_adj 和 sysctl 重启后会失效。"
echo "建议把 watch 模式加进开机自启，见 mi8-memory-reserve.md。"
