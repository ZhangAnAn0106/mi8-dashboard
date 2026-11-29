import json, subprocess, sys, shutil, os

CFG = "/data/data/com.termux/files/home/xray/config-gw.json"
XRAY = "/data/data/com.termux/files/home/xray/xray"

with open(CFG) as f:
    cfg = json.load(f)

rules = cfg.get("routing", {}).get("rules", [])
domains = ["connectivitycheck.gstatic.com", "connectivitycheck.android.com"]

for r in rules:
    # Panel rules don't count: a panel direct rule for these domains
    # would sit behind gstatic.com,proxy / android.com,proxy in the
    # panel list and never match (first-match, domain: covers
    # subdomains). Only a built-in rule placed before the panel rules
    # fixes the WiFi check, so only built-ins count as "present".
    if isinstance(r, dict) and r.get("panel_rule"):
        continue
    d = r.get("domain", [])
    if isinstance(d, str):
        d = [d]
    if any(x in d for x in domains):
        print("already present, nothing to do")
        sys.exit(0)

# Insert at the end of the built-in rules, i.e. right before the first
# panel rule (panel rules sit between the built-ins and the catch-all
# balancer rule). Inserting before the catch-all would land behind the
# panel gstatic.com,proxy / android.com,proxy rules and be shadowed.
idx = None
for i, r in enumerate(rules):
    if isinstance(r, dict) and r.get("panel_rule"):
        idx = i
        break
if idx is None:
    for i, r in enumerate(rules):
        if "balancerTag" in r:
            idx = i
            break
if idx is None:
    idx = len(rules)

rules.insert(idx, {"type": "field", "domain": domains, "outboundTag": "direct"})

tmp = CFG + ".tmp.json"
with open(tmp, "w") as f:
    json.dump(cfg, f, indent=2)

res = subprocess.run([XRAY, "-test", "-config", tmp], capture_output=True, text=True)
print(res.stdout)
print(res.stderr)
if res.returncode != 0:
    print("xray -test FAILED, not replacing config")
    os.remove(tmp)
    sys.exit(1)

shutil.copy(CFG, CFG + ".bak")
shutil.move(tmp, CFG)
print("config updated, backup at " + CFG + ".bak")
print("now restart the gateway: su -c 'sh /data/data/com.termux/files/home/restart-gw.sh'")
