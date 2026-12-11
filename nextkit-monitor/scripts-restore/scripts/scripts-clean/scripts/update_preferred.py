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
    ("MJZ", "https://cf.junzhen.qzz.io/best_ips.txt", "all"),
    ("Mia", "https://bestcf.tools12345.com/xinyitang3/ipv4.txt", "all"),
    ("LZ", "https://raw.githubusercontent.com/love-ztm/cfip/refs/heads/main/ubest_ips.txt", "all"),
    ("vvHan", "https://bestcf.tools12345.com/vvhan/ipv4.txt", "all"),
    ("WeTest", "https://bestcf.tools12345.com/wetest/ipv4.txt", "all"),
    ("CFYes", "https://bestcf.tools12345.com/cfyes/ipv4.txt", "all"),
    # Per-region files: region is known from the file itself, so every
    # entry here gets a real region label even though it has no ms/speed.
    ("TC-HK", "https://bestcf.tools12345.com/tiancheng/hk.txt", "all", "HK"),
    ("TC-SG", "https://bestcf.tools12345.com/tiancheng/sg.txt", "all", "SG"),
    ("TC-JP", "https://bestcf.tools12345.com/tiancheng/jp.txt", "all", "JP"),
    ("TC-KR", "https://bestcf.tools12345.com/tiancheng/kr.txt", "all", "KR"),
    ("TC-TW", "https://bestcf.tools12345.com/tiancheng/tw.txt", "all", "TW"),
    ("S5-HK", "https://bestcf.tools12345.com/s5gy/hk.txt", "all", "HK"),
    ("S5-SG", "https://bestcf.tools12345.com/s5gy/sg.txt", "all", "SG"),
    ("S5-JP", "https://bestcf.tools12345.com/s5gy/jp.txt", "all", "JP"),
    ("S5-KR", "https://bestcf.tools12345.com/s5gy/kr.txt", "all", "KR"),
    ("S5-TW", "https://bestcf.tools12345.com/s5gy/tw.txt", "all", "TW"),
    # New wider pool (checked 2026-12-11): UOUIN has per-carrier ms + mb/s,
    # LancelotRar is a fresh global scan with SG first, cmliu is mostly SIN,
    # Joname/Senflare/MingYu are independent GitHub aggregates, and
    # cf.090227.xyz/cu is a Unicom-only pick (4 IPs, no port in file).
    ("UOUIN", "https://bestcf.tools12345.com/uouin/all.txt", "all"),
    ("Lance", "https://raw.githubusercontent.com/LancelotRar/best-cf-ips/refs/heads/main/best-cf-ip-scanned-top100.txt", "all"),
    ("cmliu", "https://bestcf.pages.dev/cmliu/all.txt", "all"),
    ("Joname", "https://raw.githubusercontent.com/joname1/BestCFip/refs/heads/main/ipv4.txt", "all"),
    ("Senflare", "https://raw.githubusercontent.com/Senflare/Senflare-IP/refs/heads/main/IPlist-Pro.txt", "all"),
    ("MingYu", "https://raw.githubusercontent.com/ymyuuu/IPDB/refs/heads/main/BestCF/bestcfv4.txt", "all"),
    ("CF-CU", "https://cf.090227.xyz/cu", "all"),
]

ASIA = ("HK", "JP", "KR", "SG", "TW", "MY", "CN", "香港", "日本", "韩国", "新加坡", "台湾", "马来")
PROMO_IPS = {"162.159.198.1", "162.159.197.1"}
# Airport/colo codes in source labels -> country code
COLO = {"HKG": "HK", "SIN": "SG", "NRT": "JP", "HND": "JP", "ICN": "KR",
        "TPE": "TW", "KUL": "MY", "LAX": "US", "SJC": "US", "SEA": "US",
        "AMS": "NL", "FRA": "DE", "LHR": "GB"}
REGION_RE = re.compile(r"\b(HK|JP|KR|SG|TW|MY|CN|US|AE|NL|DE|GB|IN|AT)\b")
CN_REGION = {"香港": "HK", "日本": "JP", "韩国": "KR", "新加坡": "SG",
             "台湾": "TW", "马来": "MY", "中国": "CN", "美国": "US"}


def region_of(label):
    """Region from the source's own label; '??' when the source gives none.
    IP-geolocation is deliberately NOT used: Cloudflare anycast IPs are
    registered in the US even when they route to an Asian colo."""
    # Mia labels hide zero-width spaces between letters (H\u200bK), strip them first.
    label = re.sub(r"[\u200b\u200c\u200d\ufeff]", "", label)
    m = REGION_RE.search(label)
    if m:
        # LZ labels these Hong Kong colos "CN"; user verified they are HK.
        return "HK" if m.group(1) == "CN" else m.group(1)
    for code, cc in COLO.items():
        if code in label:
            return cc
    for name, cc in CN_REGION.items():
        if name in label:
            return "HK" if cc == "CN" else cc
    return "??"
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
        # No operator/region restriction: keep everything, fastest wins.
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
    for src in SOURCES:
        name, url, rule = src[0], src[1], src[2]
        region_fixed = src[3] if len(src) > 3 else None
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
                sm = re.search(r"(\d+(?:\.\d+)?)\s*MB/s", label, re.IGNORECASE)
                speed = float(sm.group(1)) if sm else 0.0
                if not speed:  # MJZ-style "13M" label, treat as Mbps
                    mm = re.search(r"(\d+(?:\.\d+)?)M\]", label)
                    speed = float(mm.group(1)) / 8 if mm else 0.0
                # Known low-bandwidth nodes are traps: low latency, video stalls.
                if speed and speed < 2:
                    continue
                region = region_fixed or region_of(label)
                if region == "??":
                    # vvHan/UOUIN give no region; infer only the rough band from
                    # source-reported latency (tester is in China): <100ms is
                    # almost certainly an Asia colo, >=100ms is overseas.
                    region = "亚太" if ms < 100 else "海外"
                tag = f"{region}-{name}"
                if ms != float("inf"):
                    tag += f"-{ms:g}ms"
                if speed:
                    tag += f"-{speed:g}MBps"
                kept.append((ms, speed, len(kept), f"{ip}:{port}#{tag}"))
            report[name] = {"fetched": len(rows), "new": len(fresh), "alive": len(ok)}
        except Exception as e:  # one dead source must not kill the run
            report[name] = {"error": type(e).__name__}

    if len(kept) < 5:
        print(f"Only {len(kept)} endpoints survived; keeping previous file.", file=sys.stderr)
        return 1

    # Sort by source-reported Unicom latency where available (entries without
    # a reported ms value keep their original order at the end).
    # High-throughput nodes first (latency alone is misleading for video),
    # then the rest by reported latency.
    # Score balances both: throughput (capped) minus latency penalty.
    # e.g. 62ms/56MBps and 152ms/21MBps both rank near the top,
    # while 44ms/0.35MBps was already filtered out above.
    # GPT-friendly regions first: SG/JP/US/KR/TW work with ChatGPT, Claude,
    # Gemini and YouTube. HK blocks ChatGPT, so HK ranks below them.
    GPT_OK = ("SG", "JP", "US", "KR", "TW")
    def region_of_line(line):
        return line.split("#", 1)[1].split("-", 1)[0]
    def score(x):
        ms, speed = x[0], x[1]
        region = region_of_line(x[3])
        bonus = 8 if region in GPT_OK else (-6 if region == "HK" else 0)
        return min(speed, 30) - (ms if ms != float("inf") else 300) / 20 + bonus
    scored = sorted([x for x in kept if x[1] > 0], key=score, reverse=True)
    unknown = sorted([x for x in kept if x[1] == 0], key=lambda x: (0 if region_of_line(x[3]) in GPT_OK else 1, x[0], x[2]))
    # Guarantee GPT-friendly nodes are in the list: scored ones first (they
    # have speed/latency data), then unknown-speed ones (alive, speed will be
    # decided by v2rayNG's real test on the phone). Cap 15 so slow nodes
    # cannot crowd out the fast ones.
    gpt = [x for x in scored + unknown if region_of_line(x[3]) in GPT_OK]
    rest = [x for x in scored + unknown if region_of_line(x[3]) not in GPT_OK]
    kept = (gpt[:15] + rest)[:60]  # cap so v2rayNG real-connection testing stays quick
    lines = [line for _, _, _, line in kept]

    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M CST")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    REPORT.write_text(json.dumps({"updated": now, "total": len(kept), "sources": report},
                                 ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {len(kept)} endpoints to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
