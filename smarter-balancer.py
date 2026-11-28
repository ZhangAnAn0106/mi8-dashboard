#!/usr/bin/env python3
"""Make the Mi8 gateway balancer smarter and more responsive.

Changes ~/xray/config-gw.json (idempotent; no-op if already applied):
  1. Observatory probe interval: "1m" -> "30s" (reacts twice as fast
     when a node degrades).
  2. Balancer strategy: leastPing -> leastLoad. leastPing only looks
     at probe latency, so ALL traffic piles onto the single lowest-ping
     node and congests it. leastLoad scores each node by latency AND
     current connection count, so traffic spreads across nodes and a
     busy node gets less new traffic. Settings: cost 0, baselines
     150ms per selector entry, expected 10 concurrent connections.

Validates the new config with the real `xray -test` before replacing
the live file, and backs up to config-gw.json.bak. After running,
tap 重启网关 in the panel (or run restart-gw.sh) to apply.
"""
import json
import os
import shutil
import subprocess
import sys

HOME = os.path.expanduser("~")
CFG = os.path.join(HOME, "xray", "config-gw.json")
XRAY = os.path.join(HOME, "xray", "xray")
NEW_INTERVAL = "30s"
BASELINE = "150ms"
EXPECTED = 10


def main():
    if not os.path.isfile(CFG):
        print("config not found:", CFG)
        return 1
    if not os.path.isfile(XRAY):
        print("xray binary not found:", XRAY)
        return 1
    with open(CFG, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    changed = []

    # 1. Observatory: probe twice as often.
    obs = cfg.get("observatory")
    if isinstance(obs, dict):
        old = obs.get("probeInterval")
        if old != NEW_INTERVAL:
            obs["probeInterval"] = NEW_INTERVAL
            changed.append("observatory probeInterval %s -> %s" % (old, NEW_INTERVAL))
    else:
        print("no observatory section found; nothing to do")
        return 1

    # 2. Balancer strategy: leastPing -> leastLoad.
    routing = cfg.get("routing") or {}
    balancers = routing.get("balancers") or []
    if not balancers:
        print("no balancers found; nothing to do")
        return 1
    for b in balancers:
        if not isinstance(b, dict):
            continue
        strat = b.get("strategy") or {}
        selector = b.get("selector") or []
        n = len(selector) if selector else 2
        new_strategy = {
            "type": "leastLoad",
            "settings": {
                "cost": 0,
                "baselines": [BASELINE] * n,
                "expected": EXPECTED,
            },
        }
        if strat.get("type") != "leastLoad" or strat.get("settings") != new_strategy["settings"]:
            b["strategy"] = new_strategy
            changed.append("balancer %s strategy -> leastLoad (baselines %dx%s, expected %d)"
                           % (b.get("tag"), n, BASELINE, EXPECTED))

    if not changed:
        print("already applied: probeInterval is %s and balancer is leastLoad." % NEW_INTERVAL)
        return 0

    # Validate with the real xray before touching the live config.
    tmp = CFG + ".tmp.json"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    r = subprocess.run([XRAY, "-test", "-config", tmp],
                       capture_output=True, text=True)
    if r.returncode != 0 or "Configuration OK" not in (r.stdout + r.stderr):
        print("xray -test FAILED; live config untouched.")
        print((r.stdout + r.stderr)[-1000:])
        try:
            os.remove(tmp)
        except OSError:
            pass
        return 1

    shutil.copy2(CFG, CFG + ".bak")
    os.replace(tmp, CFG)
    print("Configuration OK.")
    for c in changed:
        print("  -", c)
    print("config updated, backup at %s.bak" % CFG)
    print("Tap 重启网关 in the panel (or run restart-gw.sh) to apply.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
