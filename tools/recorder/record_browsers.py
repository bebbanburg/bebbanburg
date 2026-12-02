#!/usr/bin/env python3
# python3 record_browsers.py chrome 113 160 | chromium 45 112 | firefox 45 200   (Linux)
# RECORDER_DIR (default: this directory) must hold ca.pem and records.jsonl from fpcapture -dir.
import json, os, re, shutil, subprocess, sys, tarfile, tempfile, time, urllib.request, zipfile

DIR = os.environ.get("RECORDER_DIR", os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(DIR, "cache")
URL = "https://capture.test:8443/r?label={label}"
CA = os.path.join(DIR, "ca.pem")
UA = {"User-Agent": "bebbanburg-recorder/1.0"}


def noproxy_env():
    return {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}


def get(url, path=None):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=600) as r:
        if path is None:
            return r.read()
        with open(path, "wb") as f:
            shutil.copyfileobj(r, f)
    return path


def done_labels():
    out = set()
    try:
        for ln in open(os.path.join(DIR, "records.jsonl")):
            out.add(json.loads(ln).get("label"))
    except FileNotFoundError:
        pass
    return out


def run(cmd, timeout, env):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
        return r.returncode, r.stderr.decode(errors="replace")[-300:]
    except subprocess.TimeoutExpired:
        return -9, "timeout (killed)"


def chrome_builds(lo, hi):
    d = json.loads(get("https://googlechromelabs.github.io/chrome-for-testing/known-good-versions-with-downloads.json"))
    best = {}
    for v in d["versions"]:
        dl = [x["url"] for x in v.get("downloads", {}).get("chrome", []) if x["platform"] == "linux64"]
        major = int(v["version"].split(".")[0])
        if dl and lo <= major <= hi:
            best[major] = (v["version"], dl[0])  # ascending list: keeps the latest per major
    return [best[m] for m in sorted(best)]


def run_chrome(version, url):
    label = f"chrome-{version}"
    tmp = tempfile.mkdtemp(dir=WORK)
    try:
        zipfile.ZipFile(get(url, os.path.join(tmp, "c.zip"))).extractall(tmp)
        for root, _, files in os.walk(tmp):
            for f in files:
                if f.startswith("chrome") or f.endswith(".so"):
                    os.chmod(os.path.join(root, f), 0o755)
        binp = os.path.join(tmp, "chrome-linux64", "chrome")
        # Some builds hang in --headless=new; --headless=old has the same network stack.
        for mode in ("--headless=new", "--headless=old"):
            cmd = [binp, mode, "--no-sandbox", "--no-proxy-server", "--disable-gpu", "--no-first-run",
                   "--ignore-certificate-errors", "--host-resolver-rules=MAP capture.test 127.0.0.1",
                   f"--user-data-dir={tempfile.mkdtemp(dir=tmp)}", "--dump-dom", URL.format(label=label)]
            code, err = run(cmd, 30, noproxy_env())
            if label in done_labels():
                return 0, ""
        return code, err
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# Chrome for Testing starts at 113. Older majors come from Chromium snapshots at
# each milestone's branch point (chromiumdash lists them from M59).
OLD_BRANCH = {45: 330231, 46: 338390, 47: 350966, 48: 359700, 49: 369907, 50: 378081, 51: 386251, 52: 394939,
              53: 403382, 54: 414607, 55: 423768, 56: 433059, 57: 444943, 58: 454471}
SNAP = "https://storage.googleapis.com/chromium-browser-snapshots/Linux_x64/"
SNAP_LIST = "https://www.googleapis.com/storage/v1/b/chromium-browser-snapshots/o?delimiter=/&fields=prefixes,nextPageToken&prefix=Linux_x64/"
XDISPLAY = ":99"
# Chromium before 59, Firefox before 57 and Firefox 69 to 7x crash or never
# connect on current distributions; set OLD_ROOT to a chroot of an older one
# (see README) to run them there.
OLD_ROOT = os.environ.get("OLD_ROOT", "")


def branch_points():
    out = dict(OLD_BRANCH)
    for m in json.loads(get("https://chromiumdash.appspot.com/fetch_milestones?only_branched=true")):
        out[m["milestone"]] = m["chromium_main_branch_position"]
    return out


def snapshots_at(pos, n=6):
    """The newest snapshots at or before pos, newest first (some builds are broken)."""
    found = []
    block = pos // 100
    for b in range(block, block - 40, -1):  # 100 revisions per listing
        token = ""
        while True:
            d = json.loads(get(SNAP_LIST + str(b) + (f"&pageToken={token}" if token else "")))
            found += [int(r) for r in (p.split("/")[1] for p in d.get("prefixes", []))
                      if r.isdigit() and int(r) // 100 == b and int(r) <= pos]
            token = d.get("nextPageToken")
            if not token:
                break
        if len(found) >= n:
            break
    return sorted(found, reverse=True)[:n]


def ensure_xvfb():
    """Builds without headless mode get a private virtual display."""
    if not os.path.exists("/tmp/.X11-unix/X" + XDISPLAY[1:]):
        subprocess.Popen(["Xvfb", XDISPLAY, "-screen", "0", "1280x800x24"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)


def fetched(label):
    try:
        for ln in open(os.path.join(DIR, "records.jsonl")):
            r = json.loads(ln)
            if r.get("label") == label and "fetch" in r:
                return True
    except FileNotFoundError:
        pass
    return False


def run_windowed(cmd, label, env, timeout=40, old=False):
    """Run a browser (on the virtual display unless headless) until the page's fetch() arrived."""
    ensure_xvfb()
    env = dict(env, DISPLAY=XDISPLAY)
    if old and OLD_ROOT:
        keep = {k: env[k] for k in ("DISPLAY", "LD_LIBRARY_PATH", "MOZ_HEADLESS") if k in env}
        cmd = ["sudo", "chroot", f"--userspec={os.getuid()}:{os.getgid()}", OLD_ROOT,
               "env", "HOME=/tmp"] + [f"{k}={v}" for k, v in keep.items()] + cmd
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env, start_new_session=True)
    t = time.time()
    while time.time() - t < timeout and not fetched(label) and p.poll() is None:
        time.sleep(0.5)
    time.sleep(1)
    try:
        os.killpg(p.pid, 9)  # the browser's helper processes too
    except ProcessLookupError:
        pass
    err = p.communicate()[1].decode(errors="replace")[-300:]
    return (0 if fetched(label) else -1), err


def run_chromium(major, pos):
    err = "no snapshot"
    for shift in (0, 4000, 8000):  # a branch point can still carry the previous version
        for rev in snapshots_at(pos + shift):
            label, code, err = run_snapshot(major, rev)
            if label is not None:
                return label, code, err
            if f"Chromium {major - 1}." in err:
                break
        else:
            break
    return None, -1, err


def run_snapshot(major, rev):
    tmp = tempfile.mkdtemp(dir=WORK)
    try:
        zipfile.ZipFile(get(f"{SNAP}{rev}/chrome-linux.zip", os.path.join(tmp, "c.zip"))).extractall(tmp)
        for root, _, files in os.walk(tmp):
            for f in files:
                os.chmod(os.path.join(root, f), 0o755)
        binp = os.path.join(tmp, "chrome-linux", "chrome")
        env = noproxy_env()
        old = os.path.join(DIR, "oldlibs")  # e.g. libgconf-2.so.4, gone from current distributions
        if os.path.isdir(old):
            env["LD_LIBRARY_PATH"] = old
        out = subprocess.run([binp, "--version"], capture_output=True, timeout=30, env=env).stdout.decode()
        if not out.strip() and major >= 59:  # some builds print no version
            out = subprocess.run([binp, "--headless", "--no-sandbox", "--disable-gpu", "--dump-dom",
                                  "data:text/html,<script>document.write(navigator.userAgent)</script>"],
                                 capture_output=True, timeout=60, env=env).stdout.decode()
        m = re.search(r"(\d+)\.\d+\.\d+\.\d+", out)
        if not m or int(m.group(1)) != major:
            return None, -1, f"snapshot {rev} reports {out.strip()!r}"
        label = f"chrome-{m.group(0)}"
        cmd = [binp, "--no-sandbox", "--no-proxy-server", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
               "--ignore-certificate-errors", "--host-resolver-rules=MAP capture.test 127.0.0.1",
               f"--user-data-dir={tempfile.mkdtemp(dir=tmp)}", URL.format(label=label)]
        code, err = run_windowed(cmd, label, env, old=major < 59)
        return label, code, err
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def firefox_versions(lo, hi):
    html = get("https://archive.mozilla.org/pub/firefox/releases/").decode()
    best = {}
    for v in set(re.findall(r'releases/(\d+\.\d+(?:\.\d+)?)/', html)):
        major = int(v.split(".")[0])
        key = tuple(int(x) for x in v.split("."))
        if lo <= major <= hi and (major not in best or key > best[major][0]):
            best[major] = (key, v)
    return [best[m][1] for m in sorted(best)]


def run_firefox(version):
    label = f"firefox-{version}"
    tmp = tempfile.mkdtemp(dir=WORK)
    try:
        base = f"https://archive.mozilla.org/pub/firefox/releases/{version}/linux-x86_64/en-US/firefox-{version}"
        arc = None
        for ext in (".tar.xz", ".tar.bz2"):
            try:
                arc = get(base + ext, os.path.join(tmp, "ff" + ext))
                break
            except Exception:
                continue
        if not arc:
            return -1, "download failed"
        tarfile.open(arc).extractall(tmp)
        prof = os.path.join(tmp, "profile")
        os.makedirs(prof)
        major = int(version.split(".")[0])
        db = "sql" if major >= 58 else "dbm"  # cert9.db from Firefox 58, cert8.db before
        subprocess.run(["certutil", "-N", "-d", f"{db}:{prof}", "--empty-password"], capture_output=True)
        subprocess.run(["certutil", "-A", "-n", "capture", "-t", "C,,", "-i", CA, "-d", f"{db}:{prof}"], capture_output=True)
        with open(os.path.join(prof, "user.js"), "w") as f:
            f.write('user_pref("network.dns.localDomains", "capture.test");\n'
                    'user_pref("network.proxy.type", 0);\n'
                    'user_pref("browser.shell.checkDefaultBrowser", false);\n'
                    'user_pref("app.update.enabled", false);\n'
                    'user_pref("datareporting.policy.dataSubmissionEnabled", false);\n')
        binp = os.path.join(tmp, "firefox", "firefox")
        if major < 57:  # no --screenshot; headless only on newer builds
            return run_windowed([binp, "--no-remote", "--profile", prof, URL.format(label=label)], label, noproxy_env(), old=True)
        cmd = [binp, "--headless", "--no-remote", "--profile", prof, "--screenshot", os.path.join(tmp, "s.png"), URL.format(label=label)]
        env = dict(noproxy_env(), MOZ_HEADLESS="1")
        code, err = run_windowed(cmd, label, env, timeout=30)
        if code != 0 and OLD_ROOT:  # older content sandboxes reject clone3 from current glibc
            code, err = run_windowed(cmd, label, env, timeout=30, old=True)
        return code, err
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    os.makedirs(WORK, exist_ok=True)
    which, lo, hi = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    have = done_labels()
    if which == "chrome":
        items = [(f"chrome-{v}", lambda v=v, u=u: run_chrome(v, u)) for v, u in chrome_builds(lo, hi)]
    elif which == "chromium":
        bp = branch_points()
        for major in range(lo, min(hi, 112) + 1):
            if major not in bp or any(l.startswith(f"chrome-{major}.") for l in done_labels()):
                continue
            t = time.time()
            label, code, err = run_chromium(major, bp[major])
            ok = label is not None and label in done_labels()
            print(f"chromium {major} ({label}): {'OK' if ok else 'FAIL'} ({time.time()-t:.0f}s) {'' if ok else err}", flush=True)
        return
    elif which == "firefox":
        items = [(f"firefox-{v}", lambda v=v: run_firefox(v)) for v in firefox_versions(lo, hi)]
    else:
        sys.exit("usage: record_browsers.py chrome|chromium|firefox LO HI")
    for label, fn in items:
        if label in have:
            continue
        t = time.time()
        code, err = fn()
        ok = label in done_labels()
        print(f"{label}: {'OK' if ok else 'FAIL'} ({time.time()-t:.0f}s) {'' if ok else err}", flush=True)


if __name__ == "__main__":
    main()
