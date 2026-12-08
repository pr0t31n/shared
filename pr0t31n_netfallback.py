#!/usr/bin/env python3
"""pr0t31n_netfallback — resilient GitHub downloads for pr0t31n installers.

raw.githubusercontent.com and the release-asset hosts
(release-assets.githubusercontent.com / objects.githubusercontent.com) go down
independently of github.com.  This module checks them once, up front, and
routes every GitHub download through a chain of alternatives:

  raw file  (raw.githubusercontent.com/<o>/<r>/<ref>/<path>)
     1. local clone of the repo  (/opt/pr0t31n/<repo>, /opt/<repo>)
     2. raw.githubusercontent.com          — skipped when probed DOWN
     3. jsDelivr  cdn.jsdelivr.net/gh/...  — public repos, files <= 20 MB
     4. GitHub contents API (raw media)    — any repo, <= 100 MB, token for private
     5. user mirrors  ($PR0T31N_GH_MIRRORS, comma-separated URL prefixes)

  release asset  (github.com/<o>/<r>/releases/...)
     1. github.com (redirects to *.githubusercontent.com) — skipped when DOWN
     2. user mirrors
     (callers then fall back to go install / cargo / apt / offline bundle)

  offline bundle  (pr0t31n/OfflineInstallers — a PRIVATE repo)
     1. local clone (/opt/pr0t31n/OfflineInstallers, /opt/OfflineInstallers)
     2. contents API with token (works while githubusercontent is down)
     3. raw with token                     — skipped when DOWN
     4. authenticated git clone/pull into /opt/pr0t31n/OfflineInstallers

Probe results are exported in the environment (PR0T31N_GH_RAW,
PR0T31N_GH_ASSETS = up|down) so child install.py processes inherit them
instead of re-probing.  Set either variable yourself to force a mode, e.g.
PR0T31N_GH_RAW=down to test the fallbacks.

Token: passed explicitly, or $PR0T31N_GH_TOKEN / $GITHUB_TOKEN / $GH_TOKEN.

CLI (for shell installers):
    python3 pr0t31n_netfallback.py status
    python3 pr0t31n_netfallback.py fetch URL -o FILE
    python3 pr0t31n_netfallback.py bundle NAME -o TARBALL

Standard library only; Python 3.7+.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

__all__ = [
    "raw_up", "assets_up", "preflight", "fetch", "urlretrieve", "read_url",
    "offline_bundle", "candidates",
]

ENV_RAW = "PR0T31N_GH_RAW"
ENV_ASSETS = "PR0T31N_GH_ASSETS"
ENV_MIRRORS = "PR0T31N_GH_MIRRORS"

LOCAL_ROOTS = ("/opt/pr0t31n", "/opt")
OFFLINE_OWNER = "pr0t31n"
OFFLINE_REPO = "OfflineInstallers"
OFFLINE_DIR = "/opt/pr0t31n/OfflineInstallers"
OFFLINE_DIRS = (OFFLINE_DIR, "/opt/OfflineInstallers")

UA = "pr0t31n-installer"
PROBE_TIMEOUT = 6
# GitHub's CDN intermittently hands out connections that trickle at ~15 KB/s
# (normal is MB/s) — measured ~1 in 4 release downloads.  A fresh connection
# almost always gets full speed, so early attempts abort below a speed floor
# and reconnect; the final attempt has no floor so genuinely slow links still
# finish.
LOW_SPEED_BPS = 64 * 1024       # abort a transfer averaging below this …
LOW_SPEED_WINDOW = 10           # … over this many seconds (non-final attempts)
NET_ATTEMPTS = 3                # connection attempts per source


def _say(msg: str, log=None) -> None:
    if log:
        log(msg)
    else:
        print(f"  [*] {msg}", flush=True)


def _token(token: str | None = None) -> str:
    return (token or os.environ.get("PR0T31N_GH_TOKEN")
            or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "")


# ── reachability ─────────────────────────────────────────────────────────────

def _host_up(url: str, timeout: int = PROBE_TIMEOUT) -> bool:
    """True if the host answers HTTP with a non-5xx status."""
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": UA})

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):  # a 3xx answer means the host is up
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status < 500
    except urllib.error.HTTPError as e:
        return e.code < 500
    except Exception:
        return False


def _cached(env: str, probe) -> bool:
    v = os.environ.get(env, "").strip().lower()
    if v in ("up", "down"):
        return v == "up"
    up = probe()
    os.environ[env] = "up" if up else "down"   # inherited by child processes
    return up


def raw_up() -> bool:
    return _cached(ENV_RAW, lambda: _host_up("https://raw.githubusercontent.com/"))


def assets_up() -> bool:
    return _cached(ENV_ASSETS, lambda: (
        _host_up("https://release-assets.githubusercontent.com/")
        or _host_up("https://objects.githubusercontent.com/")))


def preflight(log=None, force: bool = False) -> dict:
    """Probe once at the start of an install and report.  Returns {raw, assets}."""
    if force:
        os.environ.pop(ENV_RAW, None)
        os.environ.pop(ENV_ASSETS, None)
    st = {"raw": raw_up(), "assets": assets_up()}
    if st["raw"] and st["assets"]:
        _say("githubusercontent.com reachable — normal downloads", log)
    else:
        down = [n for n, k in (("raw.githubusercontent.com", "raw"),
                               ("release assets", "assets")) if not st[k]]
        _say(f"{', '.join(down)} DOWN — using fallbacks "
             "(local clones, jsDelivr, GitHub API, git, package managers)", log)
    return st


# ── URL parsing ──────────────────────────────────────────────────────────────

def _parse_raw(url: str):
    """-> (owner, repo, ref, path) for raw.githubusercontent.com or github.com/.../raw/ URLs."""
    u = urllib.parse.urlsplit(url)
    parts = [p for p in u.path.split("/") if p]
    if u.netloc == "raw.githubusercontent.com" and len(parts) >= 4:
        o, r, rest = parts[0], parts[1], parts[2:]
    elif u.netloc == "github.com" and len(parts) >= 5 and parts[2] in ("raw", "blob"):
        o, r, rest = parts[0], parts[1], parts[3:]
    else:
        return None
    if rest[0] == "refs" and len(rest) >= 4 and rest[1] in ("heads", "tags"):
        ref, path = rest[2], rest[3:]
    else:
        ref, path = rest[0], rest[1:]
    if not path:
        return None
    return o, r, ref, "/".join(path)


def _is_release(url: str) -> bool:
    u = urllib.parse.urlsplit(url)
    return u.netloc == "github.com" and "/releases/" in u.path and "/download/" in u.path


def _local_clone(owner: str, repo: str):
    for root in LOCAL_ROOTS:
        d = os.path.join(root, repo)
        cfg = os.path.join(d, ".git", "config")
        try:
            with open(cfg, encoding="utf-8", errors="ignore") as f:
                if f"{owner}/{repo}".lower() in f.read().lower():
                    return d
        except OSError:
            continue
    return None


def _mirrors(url: str) -> list:
    out = []
    for m in os.environ.get(ENV_MIRRORS, "").split(","):
        m = m.strip()
        if m:
            out.append(("mirror", m + url if m.endswith("/") else f"{m}/{url}", {}))
    return out


def candidates(url: str, token: str | None = None) -> list:
    """Ordered [(label, url_or_path, headers)] to try for *url*.  label 'local' = filesystem path."""
    tok = _token(token)
    auth = {"Authorization": f"token {tok}"} if tok else {}
    raw = _parse_raw(url)
    if raw:
        o, r, ref, path = raw
        out = []
        d = _local_clone(o, r)
        if d and os.path.isfile(os.path.join(d, path)):
            out.append(("local", os.path.join(d, path), {}))
        if raw_up():
            out.append(("raw", f"https://raw.githubusercontent.com/{o}/{r}/{ref}/{path}", auth))
        out.append(("jsdelivr", f"https://cdn.jsdelivr.net/gh/{o}/{r}@{ref}/{path}", {}))
        api = (f"https://api.github.com/repos/{o}/{r}/contents/"
               f"{urllib.parse.quote(path)}?ref={urllib.parse.quote(ref)}")
        out.append(("github-api", api, dict(auth, Accept="application/vnd.github.raw")))
        return out + _mirrors(url)
    if _is_release(url):
        out = [("github", url, {})] if assets_up() else []
        return out + _mirrors(url)
    return [("direct", url, {})]


# ── downloading ──────────────────────────────────────────────────────────────

def _download(src: str, headers: dict, dest: str, timeout: int,
              speed_floor: bool = True) -> None:
    hdrs = {"User-Agent": UA}
    hdrs.update(headers)
    req = urllib.request.Request(src, headers=hdrs)
    tmp = f"{dest}.part-{os.getpid()}"
    # Per-read stall limit plus an overall wall-clock deadline, so a source that
    # trickles bytes can't hold up the install — we move on to the next source.
    deadline = time.monotonic() + timeout
    win_start, win_bytes = time.monotonic(), 0
    try:
        with urllib.request.urlopen(req, timeout=min(timeout, 30)) as r, open(tmp, "wb") as f:
            while True:
                chunk = r.read(1 << 16)
                if not chunk:
                    break
                f.write(chunk)
                now = time.monotonic()
                if now > deadline:
                    raise OSError(f"exceeded {timeout}s deadline")
                # Low-speed abort (like curl --speed-limit): a CDN edge that
                # trickles bytes is treated as down; a retry usually lands on
                # a healthy edge.
                win_bytes += len(chunk)
                if speed_floor and now - win_start >= LOW_SPEED_WINDOW:
                    if win_bytes / (now - win_start) < LOW_SPEED_BPS:
                        raise OSError("transfer too slow — reconnecting")
                    win_start, win_bytes = now, 0
        if os.path.getsize(tmp) == 0:
            raise OSError("empty response")
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def fetch(url: str, dest: str, *, token: str | None = None, timeout: int = 120,
          quiet: bool = False, log=None) -> bool:
    """Download *url* to *dest* via the fallback chain.  Returns True on success."""
    d = os.path.dirname(os.path.abspath(dest))
    os.makedirs(d, exist_ok=True)
    errors = []
    for label, src, hdrs in candidates(url, token):
        try:
            if label == "local":
                shutil.copyfile(src, dest)
            else:
                for attempt in range(NET_ATTEMPTS):
                    try:
                        _download(src, hdrs, dest, timeout,
                                  speed_floor=attempt + 1 < NET_ATTEMPTS)
                        break
                    except urllib.error.HTTPError as e:
                        if e.code < 500 or attempt + 1 == NET_ATTEMPTS:
                            raise          # 4xx won't improve on retry
                    except Exception:
                        if attempt + 1 == NET_ATTEMPTS:
                            raise
            if label not in ("raw", "github", "direct") and not quiet:
                _say(f"fetched {os.path.basename(dest)} via {label}", log)
            return True
        except Exception as e:  # noqa: BLE001 — try next source
            errors.append(f"{label}: {getattr(e, 'code', '') or e}")
    if not quiet:
        _say(f"all sources failed for {url} ({'; '.join(errors) or 'no candidates'})", log)
    return False


def urlretrieve(url: str, filename, *a, **k):
    """Drop-in for urllib.request.urlretrieve; raises OSError on failure."""
    if not fetch(url, str(filename), quiet=True):
        raise OSError(f"download failed from all sources: {url}")
    return str(filename), None


def read_url(url: str, *, token: str | None = None, timeout: int = 30) -> bytes | None:
    fd, tmp = tempfile.mkstemp(prefix="nf_")
    os.close(fd)
    try:
        return open(tmp, "rb").read() if fetch(url, tmp, token=token, timeout=timeout, quiet=True) else None
    finally:
        os.unlink(tmp)


# ── offline bundles (private pr0t31n/OfflineInstallers) ─────────────────────

def _assemble_local(name: str, dest: str) -> bool:
    single = f"{name}_offline_kali.tar.gz"
    prefix = f"{name}_offline_kali.part."
    for d in OFFLINE_DIRS:
        if not os.path.isdir(d):
            continue
        if os.path.isfile(os.path.join(d, single)):
            shutil.copyfile(os.path.join(d, single), dest)
            return True
        parts = sorted(f for f in os.listdir(d) if f.startswith(prefix))
        if parts:
            with open(dest, "wb") as out:
                for p in parts:
                    with open(os.path.join(d, p), "rb") as f:
                        shutil.copyfileobj(f, out, 1 << 20)
            return True
    return False


def _remote_listing(tok: str, ref: str = "main") -> list:
    """Filenames at the root of OfflineInstallers via the API (needs token: private repo)."""
    req = urllib.request.Request(
        f"https://api.github.com/repos/{OFFLINE_OWNER}/{OFFLINE_REPO}/contents/?ref={ref}",
        headers={"User-Agent": UA, "Accept": "application/vnd.github+json",
                 **({"Authorization": f"token {tok}"} if tok else {})})
    with urllib.request.urlopen(req, timeout=20) as r:
        return [e["name"] for e in json.loads(r.read()) if e.get("type") == "file"]


def _git_sync(git_env: dict | None, tok: str, log) -> bool:
    git = shutil.which("git")
    if not git:
        return False
    env = dict(git_env or os.environ)
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    url = f"https://github.com/{OFFLINE_OWNER}/{OFFLINE_REPO}.git"
    if tok and "GIT_ASKPASS" not in env:
        url = url.replace("https://", f"https://{urllib.parse.quote(tok, safe='')}@", 1)
    if os.path.isdir(os.path.join(OFFLINE_DIR, ".git")):
        _say(f"updating {OFFLINE_DIR} via git …", log)
        cmd = [git, "-C", OFFLINE_DIR, "pull", "--ff-only"]
    else:
        _say(f"cloning {OFFLINE_REPO} into {OFFLINE_DIR} via git …", log)
        os.makedirs(os.path.dirname(OFFLINE_DIR), exist_ok=True)
        cmd = [git, "clone", "--depth=1", url, OFFLINE_DIR]
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=1800)
        return r.returncode == 0 or os.path.isdir(OFFLINE_DIR)
    except Exception:
        return False


def offline_bundle(name: str, dest: str, *, token: str | None = None,
                   git_env: dict | None = None, log=None) -> bool:
    """Write <name>_offline_kali.tar.gz (reassembling .part.* files) to *dest*."""
    tok = _token(token)
    if _assemble_local(name, dest):
        _say(f"{name}: offline bundle taken from local OfflineInstallers clone", log)
        return True

    single = f"{name}_offline_kali.tar.gz"
    prefix = f"{name}_offline_kali.part."
    try:
        names = _remote_listing(tok)
    except Exception:
        names = []
    files = [single] if single in names else sorted(n for n in names if n.startswith(prefix))
    if files:
        tmpd = tempfile.mkdtemp(prefix=f"nf_{name}_")
        try:
            got = []
            for fn in files:
                p = os.path.join(tmpd, fn)
                if not fetch(f"https://raw.githubusercontent.com/{OFFLINE_OWNER}/"
                             f"{OFFLINE_REPO}/main/{fn}", p, token=tok, timeout=600,
                             quiet=True, log=log):
                    break
                got.append(p)
            if len(got) == len(files):
                with open(dest, "wb") as out:
                    for p in got:
                        with open(p, "rb") as f:
                            shutil.copyfileobj(f, out, 1 << 20)
                _say(f"{name}: offline bundle downloaded ({len(files)} file(s))", log)
                return True
        finally:
            shutil.rmtree(tmpd, ignore_errors=True)

    if _git_sync(git_env, tok, log) and _assemble_local(name, dest):
        _say(f"{name}: offline bundle taken from git clone", log)
        return True
    _say(f"{name}: offline bundle unavailable from every source", log)
    return False


# ── CLI ──────────────────────────────────────────────────────────────────────

def _main(argv: list) -> int:
    import argparse
    p = argparse.ArgumentParser(prog="pr0t31n_netfallback")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("status")
    f = sub.add_parser("fetch")
    f.add_argument("url")
    f.add_argument("-o", "--output", required=True)
    b = sub.add_parser("bundle")
    b.add_argument("name")
    b.add_argument("-o", "--output", required=True)
    a = p.parse_args(argv)
    if a.cmd == "status":
        st = preflight(force=False)
        print(f"raw={'up' if st['raw'] else 'down'} assets={'up' if st['assets'] else 'down'}")
        return 0
    if a.cmd == "fetch":
        return 0 if fetch(a.url, a.output) else 1
    if a.cmd == "bundle":
        return 0 if offline_bundle(a.name, a.output) else 1
    p.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
