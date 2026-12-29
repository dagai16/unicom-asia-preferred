#!/usr/bin/env python3
"""Aggregate Unicom/Asia preferred-IP sources, liveness-check, write one txt.

Runs in GitHub Actions. The runner is NOT on China Unicom, so TCP checks here
only filter out dead endpoints; they do not rank latency for Unicom users.
Original source order is preserved for that reason.
"""
import json
import re
import socket
import ssl
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from pathlib import Path

SOURCES = [
    # name, url, keep rule: "asia" = Asia-labelled lines, "unicom" = Unicom-labelled lines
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
    # Added 2026-12-28 source recheck: Tiancheng's second HK list, fresh
    # daily (file stamped 12-27 07:35), 10 HK entries with only 2 already
    # in the published 60. HK is the fastest region on the user's line,
    # so extra HK candidates earn their slots; same per-source cap.
    ("TC2-HK", "https://bestcf.tools12345.com/tiancheng2/hk.txt", "all", "HK"),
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
    ("Gslege", "https://bestcf.pages.dev/gslege/Cfxyz.txt", "all"),
    ("Gslege-JP", "https://bestcf.pages.dev/gslege/JP.txt", "all", "JP"),
    ("Gslege-SG", "https://bestcf.pages.dev/gslege/SG.txt", "all", "SG"),
    ("Ahang", "https://raw.githubusercontent.com/ahang39/router/refs/heads/main/all.txt", "all"),
    ("Lance", "https://raw.githubusercontent.com/LancelotRar/best-cf-ips/refs/heads/main/best-cf-ip-scanned-top100.txt", "all"),
    ("Joname", "https://raw.githubusercontent.com/joname1/BestCFip/refs/heads/main/ipv4.txt", "all"),
    ("MingYu", "https://raw.githubusercontent.com/ymyuuu/IPDB/refs/heads/main/BestCF/bestcfv4.txt", "all"),
    ("CF-CU", "https://cf.090227.xyz/cu", "all"),
    ("LZJ", "https://bestcf.pages.dev/lzj/all.txt", "all"),
    ("SS", "https://raw.githubusercontent.com/svip-s/cloudflare_ip/refs/heads/main/best_ips.txt", "all"),
    # Added 2026-12-16 after full-web recheck (all fetched+verified that evening):
    # Gslege speed list (= ZhiXuan top10, ~33MB/s tester-capped, no ms),
    # Gslege per-region JP/SG, Ahang SG with ms+MB/s, Meishero NRT router-tested
    # ms+MB/s, Yuanxiawan HKG/SIN labels, vipmc838 carrier-split (Unicom lines
    # only; currently identical to vvHan Unicom lines, kept as backup).
    ("YuanHK", "https://raw.githubusercontent.com/yuanxiawan/cfipv4db/refs/heads/main/cfip.txt", "all"),
    ("vipmc", "https://raw.githubusercontent.com/vipmc838/cf_best_ip/main/cloudflare_bestip.txt", "unicom"),
    # Landing-pool sources (added 2026-12-18, cf-borrowed-exit method):
    # public ProxyIP pools screened for residential (家宽) exits. Only
    # HK/TW rows are taken, and every candidate must pass the real-dial
    # SNI-relay + ASN/hosting screening in classify_pool() below before
    # it may enter the list; the 家宽 label is earned there, never taken
    # from the pool's own label. PoolAPAC is latency-ranked per region,
    # PoolBestProxy is refreshed through the day, PoolHKTop is the daily
    # HK top pick. Subscription link and output format are unchanged.
    ("PoolAPAC", "https://cdn.jsdelivr.net/gh/weduolijia/-CF-IP@main/raw.all", "pool"),
    ("PoolBestProxy", "https://raw.githubusercontent.com/ymyuuu/IPDB/refs/heads/main/BestProxy/bestproxy&country.txt", "pool"),
    ("PoolHKTop", "https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/HK-TOP10.txt", "all", "HK"),
    # Added 2026-12-25 source recheck: CB-X2-Jun/cf-proxyip-lists updates
    # twice daily; its HK/TW 443 candidates had zero overlap with the pools
    # above. Same screening and quality gate as every pool source; the
    # file lists region as IP:port:CC, normalised in parse() below.
    ("PoolCBX", "https://raw.githubusercontent.com/CB-X2-Jun/cf-proxyip-lists/main/proxyip.txt", "pool"),
]
POOL_SOURCES = {"PoolAPAC", "PoolBestProxy", "PoolHKTop", "PoolCBX"}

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
        # PoolCBX lists region as IP:port:CC instead of IP:port#CC.
        line = re.sub(r":([A-Z]{2})$", r"#\1", line)
        m = LINE_RE.match(line)
        if not m:
            continue
        ip, port, label = m.group(1), int(m.group(2) or 443), (m.group(3) or "").strip()
        if ip in PROMO_IPS or not (1 <= port <= 65535):
            continue
        # User is on Guangdong Unicom. Other-carrier labels only say where
        # the source measured; the anycast IP can still route well on
        # Unicom (user confirmed some are fast), so do not drop them all:
        # keep other-carrier lines only when labelled >=10MB/s, so they
        # must be clearly fast to take a slot. Unlabelled lines stay.
        if ("电信" in label or "移动" in label) and "联通" not in label:
            sm = re.search(r"(\d+(?:\.\d+)?)\s*MB/s", label, re.IGNORECASE)
            if not sm or float(sm.group(1)) < 10:
                continue
        if rule == "unicom" and "联通" not in label:
            continue
        if rule == "pool" and (port != 443 or not re.search(r"\b(HK|TW)\b", label)):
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


CLOUD_WORDS = ("alibaba", "tencent", "amazon", "google", "microsoft", "oracle",
               "huawei", "cloud", "hosting", "datacenter", "data center",
               "vps", "server", "digitalocean", "linode", "vultr", "hetzner",
               "ovh", "cloudflare", "akamai", "fastly")
REGION_COUNTRY = {"HK": "Hong Kong", "TW": "Taiwan"}


def ip_lookup(ip):
    """ASN/hosting facts for one IP (ip-api free endpoint), {} on failure."""
    try:
        url = (f"http://ip-api.com/json/{ip}"
               "?fields=status,country,isp,org,as,hosting,proxy,mobile")
        req = urllib.request.Request(url, headers={"User-Agent": "NextKit-monitor"})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read().decode("utf-8", "ignore"))
        return data if data.get("status") == "success" else {}
    except Exception:
        return {}


def relay_exit(ip, port=443):
    """Real-dial SNI-relay test: ask the candidate IP for a Cloudflare-
    fronted host and read back the exit IP + colo it relays through.
    Returns (exit_ip, colo) or (None, None). A pool IP that cannot relay
    a TLS SNI to Cloudflare is useless as a node entry, however good
    its label looks."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=6) as raw:
            with ctx.wrap_socket(raw, server_hostname="www.cloudflare.com") as tls:
                tls.settimeout(6)
                tls.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\n"
                            b"Host: www.cloudflare.com\r\n"
                            b"Connection: close\r\n\r\n")
                body = b""
                while len(body) < 4096:
                    chunk = tls.recv(1024)
                    if not chunk:
                        break
                    body += chunk
        fields = dict(line.split("=", 1) for line in
                      body.decode("utf-8", "ignore").splitlines() if "=" in line)
        return fields.get("ip"), fields.get("colo")
    except Exception:
        return None, None


def relay_speed(ip, port=443, nbytes=3000000):
    """Download throughput through the SNI relay, MB/s (0 on failure).
    Same quality bar as the rest of the list: a node that cannot move
    data does not enter, however clean its exit classification is."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=6) as raw:
            with ctx.wrap_socket(raw, server_hostname="speed.cloudflare.com") as tls:
                tls.settimeout(10)
                tls.sendall(f"GET /__down?bytes={nbytes} HTTP/1.1\r\n"
                            "Host: speed.cloudflare.com\r\n"
                            "Connection: close\r\n\r\n".encode())
                got, started = 0, None
                while got < nbytes:
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    if started is None:
                        started = time.time()
                    got += len(chunk)
                elapsed = time.time() - started if started else 0
                if got < 500000 or elapsed <= 0:
                    return 0.0
                return got / elapsed / 1000000
    except Exception:
        return 0.0


# Pool quality bar (user, 2026-12-18: 家宽也要满足条件才能放进来,
# 跟之前一样): source latency at most 100ms when labelled, and measured
# relay throughput at least 2.5MB/s. The first pool batch entered on
# classification alone and was slow on his phone, hence the speed gate.
POOL_MAX_MS = 100
POOL_MIN_MBPS = 2.5


def classify_pool(ip, port, region):
    """Screen one landing-pool candidate (cf-borrowed-exit method).

    Returns (kind, mbps): kind is "home" only when the relay real-dial
    passes AND the exit lookup shows a consumer access provider in the
    labelled region with hosting/proxy flags clear; "landing" when it
    relays but exits through a datacentre; None when it does not relay
    at all. mbps is the measured relay throughput, gated by the caller."""
    exit_ip, _colo = relay_exit(ip, port)
    if not exit_ip:
        return None, 0.0
    info = ip_lookup(exit_ip)
    kind = "landing"  # relays, exit unverified/datacentre: never 家宽
    if info:
        isp = f"{info.get('isp', '')} {info.get('org', '')} {info.get('as', '')}".lower()
        if (not info.get("hosting") and not info.get("proxy")
                and info.get("country") == REGION_COUNTRY.get(region)
                and not any(word in isp for word in CLOUD_WORDS)):
            kind = "home"
    return kind, relay_speed(ip, port)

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
            fresh = []
            for row in rows:
                if (row[0], row[1]) not in seen:
                    seen.add((row[0], row[1]))
                    fresh.append(row)
            with ThreadPoolExecutor(max_workers=24) as ex:
                flags = list(ex.map(alive, fresh))
            ok = [row for row, f in zip(fresh, flags) if f]
            pool_class = {}
            if name in POOL_SOURCES and ok:
                def _classify(row):
                    region = region_fixed or region_of(row[2])
                    return row[0], classify_pool(row[0], row[1], region)
                with ThreadPoolExecutor(max_workers=8) as ex:
                    pool_class = dict(ex.map(_classify, ok))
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
                home = False
                if name in POOL_SOURCES:
                    kind, mbps = pool_class.get(ip, (None, 0.0))
                    if kind is None:
                        continue  # did not relay on real dial: drop it
                    if ms != float("inf") and ms > POOL_MAX_MS:
                        continue  # source latency too high, same bar as before
                    if mbps < POOL_MIN_MBPS:
                        continue  # relay too slow for video, same bar as before
                    home = kind == "home"
                    speed = round(mbps, 1)
                    tag = f"{region}-{'家宽' if home else '落地'}"
                else:
                    tag = f"{region}-{name}"
                if ms != float("inf"):
                    tag += f"-{ms:g}ms"
                if speed:
                    tag += f"-{speed:g}MBps"
                kept.append((ms, speed, len(kept), f"{ip}:{port}#{tag}", name, home))
            report[name] = {"fetched": len(rows), "new": len(fresh), "alive": len(ok)}
            if pool_class:
                report[name]["pool"] = {
                    "home": sum(1 for v in pool_class.values() if v[0] == "home"),
                    "landing": sum(1 for v in pool_class.values() if v[0] == "landing"),
                    "dropped": sum(1 for v in pool_class.values() if v[0] is None),
                    "slow": sum(1 for v in pool_class.values()
                                if v[0] is not None and v[1] < POOL_MIN_MBPS),
                }
        except Exception as e:  # one dead source must not kill the run
            report[name] = {"error": type(e).__name__}

    if len(kept) < 5:
        print(f"Only {len(kept)} endpoints survived; keeping previous file.", file=sys.stderr)
        return 1

    # Sort by source-reported Unicom latency where available (entries without
    # a reported ms value keep their original order at the end).
    # High-throughput nodes first (latency alone is misleading for video),
    # then the rest by reported latency.
    # Pure speed ranking, no region preference: throughput (capped) minus
    # latency penalty. e.g. 42ms/65MBps ranks first, 152ms/21MBps next,
    # while 44ms/0.35MBps was already filtered out above.
    def score(x):
        ms, speed = x[0], x[1]
        region = x[3].split("#", 1)[1].split("-")[0]
        # Split by use (user, 2026-12-29): latency matters for X/Telegram,
        # labelled bandwidth matters for video/downloads. So this scored
        # group is the video/download group: weight bandwidth heaviest and
        # do NOT penalise 海外 here -- a 150ms/24MBps overseas node can
        # carry video better than a low-latency node of unknown bandwidth.
        # HK/TW/亚太 still get a bonus (fast on his Guangdong Unicom line,
        # 2026-12-18 phone tests); SG/JP keep a small penalty for the same
        # reason. Low-latency HK/TW for X/Telegram are guaranteed slots
        # in the unknown_ms / unknown_noms groups below, not here.
        # 2026-12-29 evening user test: HK/Asia too laggy, many Error;
        # overseas/US-type high-bandwidth streamed much smoother, so no
        # HK/TW bonus in the video group any more (亚太 keeps its bonus:
        # low latency AND labelled bandwidth).
        bonus = {"HK": -20, "TW": 0, "亚太": 10, "KR": 0, "SG": -4, "JP": -4}.get(region, 0)
        return min(speed, 25) * 1.2 - (ms if ms != float("inf") else 300) / 25 + bonus
    # Diversity caps (2026-12-16): without them the final 60 came from only
    # 4 of 25 sources. Cap each source so one tester's evening numbers cannot
    # flood the list; the client still does the real local ranking.
    def capped(rows, limit, per_source, region_caps=None):
        out, counts, rcounts = [], {}, {}
        for x in rows:
            if counts.get(x[4], 0) >= per_source:
                continue
            region = x[3].split("#", 1)[1].split("-")[0]
            if region_caps and rcounts.get(region, 0) >= region_caps.get(region, limit):
                continue
            counts[x[4]] = counts.get(x[4], 0) + 1
            rcounts[region] = rcounts.get(region, 0) + 1
            out.append(x)
            if len(out) >= limit:
                break
        return out
    # Video/download group: only labelled >=8MBps nodes earn a scored slot
    # (a 4MBps label stalls on video however low its latency; those nodes
    # can still backfill). 2026-12-29 evening: user tested overseas/US-type
    # high-bandwidth nodes much smoother, HK/Asia too laggy with many
    # unusable, and asked for more of the overseas kind. So this group
    # HK near-zero (user 2026-12-29 night: HK slow/blocked, pages wont load):
    # scored 38, 海外 cap 34, HK cap 2 per group, reserve TW/JP/SG first.
    # the strongest-bandwidth sources can actually fill the bigger group.
    # HK/TW are not dropped: a small low-latency reserve for X/Telegram/
    # web/games stays guaranteed in the two groups below (12 + 16).
    scored = capped(sorted([x for x in kept if x[1] >= 8], key=score, reverse=True),
                    38, 12, region_caps={"海外": 34, "HK": 2})
    unknown_ms = capped(sorted([x for x in kept if x[1] == 0 and x[0] != float("inf")],
                               key=lambda x: (not x[5], x[0], x[2])), 12, 8, region_caps={"HK": 2})
    # Unlabelled per-region nodes (TC-HK/S5-HK etc.) carry no ms/speed.
    # 2026-12-29 evening: HK tested too laggy/many unusable in his client,
    # so this reserve shrinks 24 -> 16 (still HK-first, per-source cap 3,
    # enough low-latency HK/TW for X/Telegram without crowding video).
    # (2026-12-28, after adding TC2-HK): at cap 4 the extra HK source
    # filled all 18 slots with HK and TW dropped to zero; cap 3 keeps
    # HK/TW mix while spreading HK across more sources.
    region_rank = {"TW": 0, "JP": 1, "SG": 2, "KR": 3, "MY": 4, "HK": 9}
    asia_first = lambda x: (region_rank.get(x[3].split("#", 1)[1].split("-")[0], 6), x[2])
    unknown_noms = capped(sorted([x for x in kept if x[1] == 0 and x[0] == float("inf")],
                                 key=asia_first), 8, 3, region_caps={"HK": 2})
    chosen = scored + unknown_ms + unknown_noms
    if len(chosen) < 60:  # backfill by labelled bandwidth first (overseas
        # included -- user wants more of those), then HK/TW low latency.
        rest = sorted([x for x in kept if x not in chosen],
                      key=lambda x: (-x[1],
                                     region_rank.get(x[3].split("#", 1)[1].split("-")[0], 6),
                                     x[0] if x[0] != float("inf") else 999, x[2]))
        non_hk = [x for x in rest if x[3].split("#",1)[1].split("-")[0] != "HK"]
        chosen += (non_hk + rest)[:60 - len(chosen)]
    kept = chosen[:60]
    lines = [line for _, _, _, line, _, _ in kept]

    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M CST")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    REPORT.write_text(json.dumps({"updated": now, "total": len(kept), "sources": report},
                                 ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {len(kept)} endpoints to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
