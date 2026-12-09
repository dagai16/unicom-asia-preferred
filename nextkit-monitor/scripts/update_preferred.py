#!/usr/bin/env python3
"""Aggregate Unicom/Asia preferred-IP sources, liveness-check, write one txt.

Runs in GitHub Actions. The runner is NOT on China Unicom, so TCP checks here
only filter out dead endpoints; they do not rank latency for Unicom users.
Original source order is preserved for that reason.
"""
import json
import re
import socket
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from pathlib import Path

SOURCES = [
    # name, url, keep rule: "asia" = Asia-labelled lines, "unicom" = Unicom-labelled lines
    ("MJZ", "https://cf.junzhen.qzz.io/best_ips.txt", "asia"),
    ("Mia", "https://bestcf.tools12345.com/xinyitang3/ipv4.txt", "asia"),
    ("LZ", "https://raw.githubusercontent.com/love-ztm/cfip/refs/heads/main/ubest_ips.txt", "asia"),
    ("vvHan", "https://bestcf.tools12345.com/vvhan/ipv4.txt", "unicom"),
    ("WeTest", "https://bestcf.tools12345.com/wetest/ipv4.txt", "unicom"),
    ("CFYes", "https://bestcf.tools12345.com/cfyes/ipv4.txt", "unicom"),
]

ASIA = ("HK", "JP", "KR", "SG", "TW", "MY", "CN", "香港", "日本", "韩国", "新加坡", "台湾", "马来")
PROMO_IPS = {"162.159.198.1", "162.159.197.1"}
LINE_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(?:#(.*))?$")

OUT = Path("data/unicom-asia.txt")
REPORT = Path("data/unicom-asia-report.json")


def parse(text, rule):
    rows = []
    for raw in text.splitlines():
        line = raw.strip().strip(",")
        m = LINE_RE.match(line)
        if not m:
            continue
        ip, port, label = m.group(1), int(m.group(2) or 443), (m.group(3) or "").strip()
        if ip in PROMO_IPS or not (1 <= port <= 65535):
            continue
        if rule == "asia" and not any(k in label for k in ASIA):
            continue
        if rule == "unicom" and "联通" not in label:
            continue
        rows.append((ip, port, label))
    return rows


def alive(row):
    ip, port, _ = row
    for _ in range(2):
        try:
            with socket.create_connection((ip, port), timeout=2.5):
                return True
        except OSError:
            continue
    return False


def main():
    seen, kept, report = set(), [], {}
    for name, url, rule in SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "NextKit-monitor"})
            with urllib.request.urlopen(req, timeout=20) as r:
                text = r.read().decode("utf-8", "ignore")
            rows = parse(text, rule)
            fresh = [row for row in rows if (row[0], row[1]) not in seen]
            for row in fresh:
                seen.add((row[0], row[1]))
            with ThreadPoolExecutor(max_workers=24) as ex:
                flags = list(ex.map(alive, fresh))
            ok = [row for row, f in zip(fresh, flags) if f]
            for ip, port, label in ok:
                m = re.search(r"(\d+(?:\.\d+)?)\s*ms", label)
                ms = float(m.group(1)) if m else float("inf")
                kept.append((ms, len(kept), f"{ip}:{port}#{name} {label}".rstrip()))
            report[name] = {"fetched": len(rows), "new": len(fresh), "alive": len(ok)}
        except Exception as e:  # one dead source must not kill the run
            report[name] = {"error": type(e).__name__}

    if len(kept) < 5:
        print(f"Only {len(kept)} endpoints survived; keeping previous file.", file=sys.stderr)
        return 1

    # Sort by source-reported Unicom latency where available (entries without
    # a reported ms value keep their original order at the end).
    kept.sort(key=lambda x: (x[0], x[1]))
    lines = [line for _, _, line in kept]

    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M CST")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(f"# Unicom Asia preferred, updated {now}, {len(lines)} endpoints\n"
                   + "\n".join(lines) + "\n", encoding="utf-8")
    REPORT.write_text(json.dumps({"updated": now, "total": len(kept), "sources": report},
                                 ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {len(kept)} endpoints to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
