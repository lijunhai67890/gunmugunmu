#!/usr/bin/env python3
"""滚木滚木: merge preferred-IP lists, screen entry-IP reputation, cap 150.

Sources: bestcf (US/JP/KR/SG/HK/TW), nyoungo/bestIp, KafeMars/best-ips-domains.
Only port 443. Entry-IP reputation only (ip-api proxy/hosting flags);
this is NOT exit cleanliness - the actual exit depends on the node used.
Stdlib only, runs in GitHub Actions.
"""
import base64
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

SOURCES = [
    ("bestcf-US", "https://bestcf.pages.dev/tiancheng/us.txt"),
    ("bestcf-JP", "https://bestcf.pages.dev/tiancheng/jp.txt"),
    ("bestcf-KR", "https://bestcf.pages.dev/tiancheng/kr.txt"),
    ("bestcf-SG", "https://bestcf.pages.dev/tiancheng/sg.txt"),
    ("bestcf-HK", "https://bestcf.pages.dev/tiancheng/hk.txt"),
    ("bestcf-TW", "https://bestcf.pages.dev/tiancheng/tw.txt"),
    ("nyoungo", "https://raw.githubusercontent.com/nyoungo/bestIp/main/best_ips.txt"),
    ("KafeMars", "https://raw.githubusercontent.com/KafeMars/best-ips-domains/main/cf-bestips.txt"),
    ("KafeMars-US", "https://raw.githubusercontent.com/KafeMars/best-ips-domains/main/CF-BestIPs-US"),
    ("KafeMars-JP", "https://raw.githubusercontent.com/KafeMars/best-ips-domains/main/CF-BestIPs-JP"),
    ("KafeMars-HK", "https://raw.githubusercontent.com/KafeMars/best-ips-domains/main/CF-BestIPs-HK"),
    ("KafeMars-SG", "https://raw.githubusercontent.com/KafeMars/best-ips-domains/main/CF-BestIPs-SG"),
]
MAX_KEEP = 150
LINE_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?")
HEADERS = {"User-Agent": "Mozilla/5.0"}


def fetch(url):
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode(errors="replace")


def collect():
    seen = {}
    for label, url in SOURCES:
        try:
            text = fetch(url)
        except Exception as e:
            print(f"skip {label}: {e}")
            continue
        count = 0
        for line in text.splitlines():
            m = LINE_RE.search(line.strip())
            if not m:
                continue
            ip, port = m.group(1), int(m.group(2) or 443)
            if port != 443:
                continue
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.is_private or addr.is_loopback or addr.is_reserved:
                continue
            if ip not in seen:
                seen[ip] = label
                count += 1
        print(label, "new", count)
    return seen


def reputation(ips):
    result = {}
    unique = sorted(ips)
    for start in range(0, len(unique), 100):
        chunk = unique[start:start + 100]
        payload = json.dumps(
            [{"query": ip,
              "fields": "status,countryCode,isp,proxy,hosting,query"}
             for ip in chunk]).encode()
        req = urllib.request.Request(
            "http://ip-api.com/batch", data=payload,
            headers={**HEADERS, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                for item in json.loads(r.read()):
                    if item.get("status") == "success" and item.get("query"):
                        result[item["query"]] = item
        except Exception as e:
            print("reputation chunk failed:", e)
    return result


def tls_ms(ip):
    """TLS handshake to the entry IP (generic SNI); returns ms or None."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    start = time.time()
    try:
        with socket.create_connection((ip, 443), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname="www.cloudflare.com"):
                return (time.time() - start) * 1000
    except Exception:
        pass
    start = time.time()
    try:
        with socket.create_connection((ip, 443), timeout=3):
            return 10000 + (time.time() - start) * 1000
    except Exception:
        return None


def main():
    candidates = collect()
    print("candidates", len(candidates))
    infos = reputation(candidates.keys())
    if not infos:
        raise SystemExit("reputation lookup returned no results")
    scored = []
    for ip, label in candidates.items():
        info = infos.get(ip)
        if not info or info.get("proxy"):
            continue  # dirty / unknown entry: drop
        score = 0
        if info.get("hosting"):
            score += 40
        if "cloudflare" in str(info.get("isp", "")).lower():
            score += 10
        scored.append((score, ip, label, info.get("countryCode", "??")))
    scored.sort(key=lambda x: (x[0], x[1]))
    pool = scored[:MAX_KEEP * 2]
    with ThreadPoolExecutor(max_workers=50) as ex:
        lat = dict(zip([x[1] for x in pool],
                       ex.map(lambda x: tls_ms(x[1]), pool)))
    alive = {ip for ip, ms in lat.items() if ms is not None}
    kept = sorted((x for x in pool if x[1] in alive),
                  key=lambda x: lat[x[1]])[:MAX_KEEP]
    print("tls alive", len(alive), "of", len(pool))
    if not kept:
        raise SystemExit("no entries left after screening")
    lines = [f"{ip}:443#{cc} · {label} · 低风险入口"
             for _s, ip, label, cc in kept]
    text = "\n".join(lines) + "\n"
    with open("sub.txt", "w") as f:
        f.write(text)
    with open("sub.b64", "w") as f:
        f.write(base64.b64encode(text.encode()).decode() + "\n")
    print("kept", len(lines))


if __name__ == "__main__":
    main()
