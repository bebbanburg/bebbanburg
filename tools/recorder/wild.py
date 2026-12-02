#!/usr/bin/env python3
# How much real-world TLS traffic the recordings cover. tlsfingerprint.io counts
# ClientHellos on two real networks (University of Colorado Boulder, Merit Network);
# this pulls the busiest ones, converts them to JA4 and matches them to the seed.
#   python3 wild.py pull wild.jsonl [--top 5000] [--days 7] [--workers 16]     (resumable)
#   python3 wild.py report wild.jsonl ../../seeds/*.jsonl
import argparse, collections, datetime, hashlib, json, os, sys, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor

API = "https://tlsfingerprint.io/api/tls/fingerprints"
UA = {"User-Agent": "bebbanburg-recorder/1.0"}


def get(url):
    for attempt in range(5):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                return json.load(r)
        except Exception as e:
            if attempt == 4:
                raise
            wait = 5 * (attempt + 1)
            if isinstance(e, urllib.error.HTTPError) and (e.headers.get("Retry-After") or "").isdigit():
                wait = int(e.headers["Retry-After"])
            print(f"retry in {wait}s {url}: {e}", file=sys.stderr)
            time.sleep(wait)


def grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def h12(s):
    return hashlib.sha256(s.encode()).hexdigest()[:12]


def ja4(d):
    """JA4, stable JA4 (as fp.FromRaw) and JA4_r from a fingerprint's detail."""
    ids = lambda k: [x["id"] & 0xFFFF for x in d.get(k) or []]
    vers = [v for v in ids("supported_versions") if not grease(v)] or [d["version"]]
    ver = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}.get(max(vers), "00")
    ciphers = [c for c in ids("cipher_suites") if not grease(c)]
    exts = []
    for e in ids("extension_list"):
        if not grease(e) and e not in exts:
            exts.append(e)
    alpn = (d.get("alpn_protocols") or [""])[0]
    code = alpn[0] + alpn[-1] if alpn else "00"
    if alpn and not (alpn[0].isalnum() and alpn[-1].isalnum()):
        code = alpn.encode().hex()[:1] + alpn.encode().hex()[-1:]
    a = f"t{ver}{'d' if 0 in exts else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{code}"
    sigs = ",".join(f"{s:04x}" for s in ids("signature_algs") if not grease(s))
    cs = ",".join(f"{c:04x}" for c in sorted(ciphers))
    b = h12(cs) if ciphers else "000000000000"
    rest = sorted(e for e in exts if e not in (0x0000, 0x0010))
    keep = [e for e in rest if e not in (0x0015, 0x0029, 0x002A, 0x0023)]
    c = lambda es: "000000000000" if not es else h12(",".join(f"{e:04x}" for e in es) + ("_" + sigs if sigs else ""))
    sa = a[:6] + f"{max(len(exts) - (len(rest) - len(keep)), 0):02d}" + a[8:]
    raw = f"{a}_{cs}_{','.join(f'{e:04x}' for e in rest)}" + (f"_{sigs}" if sigs else "")
    return f"{a}_{b}_{c(rest)}", f"{sa}_{b}_{c(keep)}", raw


def pull(out, top, days, workers):
    start = (datetime.date.today() - datetime.timedelta(days=days)).isoformat()
    have = set()
    if os.path.exists(out):
        have = {json.loads(l)["fp"] for l in open(out, encoding="utf-8") if l.strip()}
    week, page = [], 1
    while len(week) < top:
        d = get(f"{API}?page={page}&limit=200&sort=total&order=desc&search=&start={start}")
        if not d["fingerprints"]:
            break
        week += [(f["fp"], f["total"]) for f in d["fingerprints"]]
        page += 1
    todo = [(fp, n) for fp, n in week[:top] if fp not in have]

    def one(item):
        fp, n = item
        d = get(f"{API}/{fp}")
        full, stable, raw = ja4(d)
        return {"fp": fp, "week": n, "ja4": full, "ja4_stable": stable, "ja4_r": raw, "alpn": d.get("alpn_protocols") or []}

    with open(out, "a", encoding="utf-8", newline="\n") as w, ThreadPoolExecutor(workers) as ex:
        for i, row in enumerate(ex.map(one, todo), 1):
            w.write(json.dumps(row, separators=(",", ":")) + "\n")
            if i % 500 == 0:
                w.flush()
                print(f"{i}/{len(todo)}", file=sys.stderr, flush=True)


def stable_from_raw(raw):
    a, cs, exts, *sigs = raw.split("_")
    exts = exts.split(",") if exts else []
    keep = [e for e in exts if e not in ("0015", "0029", "002a", "0023")]
    tail = ("_" + sigs[0]) if sigs and sigs[0] else ""
    c = h12(",".join(keep) + tail) if keep else "000000000000"
    b = h12(cs) if cs else "000000000000"
    return f"{a[:6]}{max(int(a[6:8]) - (len(exts) - len(keep)), 0):02d}{a[8:]}_{b}_{c}"


def report(path, seeds):
    wild = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    rows = [json.loads(l) for s in seeds for l in open(s, encoding="utf-8") if l.strip()]
    full, stable = collections.defaultdict(list), collections.defaultdict(list)
    for r in rows:
        full[r["ja4"]].append(r)
        if r.get("ja4_r"):
            stable[stable_from_raw(r["ja4_r"])].append(r)
    total = sum(w["week"] for w in wild)
    by, unmatched = collections.Counter(), []
    for w in wild:
        hit = full.get(w["ja4"]) or stable.get(w["ja4_stable"]) or []
        kinds = "+".join(sorted({r["kind"] for r in hit})) or "not recorded"
        by[kinds] += w["week"]
        if not hit:
            unmatched.append(w)
    print(f"{len(wild)} fingerprints, {total:,} connections")
    for k, n in by.most_common():
        print(f"  {k:28s} {n / total:6.1%}")
    print("\nbusiest not recorded:")
    for w in sorted(unmatched, key=lambda w: -w["week"])[:30]:
        print(f"  {w['week']:>12,}  {w['ja4']}  {','.join(w['alpn'])}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["pull", "report"])
    p.add_argument("wild")
    p.add_argument("seed", nargs="*")
    p.add_argument("--top", type=int, default=5000)
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--workers", type=int, default=16)
    a = p.parse_args()
    if a.cmd == "pull":
        pull(a.wild, a.top, a.days, a.workers)
    else:
        report(a.wild, a.seed)
