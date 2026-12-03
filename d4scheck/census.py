"""Count public GitHub code that defines a RasterField, and how much of it exposes the field to forms.

Reads public code through GitHub's API. Prints and saves counts only: no repository names, so the output can't serve
as a list of targets. `search` needs a GitHub token (GITHUB_TOKEN) or the gh CLI (--gh); `exposure` reads a repo
list you give it, downloads only the files the scan needs into a temporary folder, scans them, and deletes them.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import astscan, deps, report

QUERIES = [
    "RasterField filename:models.py language:Python",
    '"models.RasterField" language:Python',
    '"fields.RasterField" language:Python',  # migrations of projects that use the field
]
# Copies of Django itself (vendored, committed virtualenvs, Django's own test apps) are not projects using the field.
VENDORED = re.compile(r"(^|/)(django/contrib/gis/|gis_tests/|site-packages/|dist-packages/|lib/python[\d.]+/|Lib/)",
                      re.I)
# Only the files the scan reads: models, admin, forms, serializers, views and settings, plus dependency files.
WANTED_NAMES = {"models.py", "admin.py", "forms.py", "serializers.py", "views.py", "viewsets.py", "api.py",
                "settings.py"}
WANTED_DIRS = {"models", "admin", "forms", "serializers", "views", "settings", "api", "viewsets"}
MAX_FILES = 200
UA = "d4scheck-census/1.0"


def prefer_ipv4():
    """Some networks stall on IPv6 to raw.githubusercontent.com; this keeps urllib on IPv4."""
    real = socket.getaddrinfo

    def only4(host, port, family=0, *args, **kwargs):
        return real(host, port, socket.AF_INET, *args, **kwargs)

    socket.getaddrinfo = only4


class Api:
    def __init__(self, use_gh: bool = False, token: str | None = None, pause: float = 7.0):
        self.use_gh = use_gh
        self.token = token
        self.pause = pause

    def get(self, path: str, params: dict | None = None) -> dict:
        query = ("?" + urllib.parse.urlencode(params)) if params else ""
        if self.use_gh:
            args = ["gh", "api", "-X", "GET", path.lstrip("/")]
            for k, v in (params or {}).items():
                args += ["-f", f"{k}={v}"]
            out = subprocess.run(args, capture_output=True, text=True, timeout=120)
            if out.returncode != 0:
                raise RuntimeError(out.stderr.strip()[:200])
            return json.loads(out.stdout)
        req = urllib.request.Request("https://api.github.com" + path + query,
                                     headers={"Accept": "application/vnd.github+json", "User-Agent": UA,
                                              **({"Authorization": f"Bearer {self.token}"} if self.token else {})})
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read().decode())


def search(api: Api, pages: int = 10) -> tuple[dict, list[str]]:
    """Run QUERIES, return (counts, own-code repo names). The caller decides whether names ever leave memory."""
    items, per_query = [], []
    for q in QUERIES:
        totals, got = [], 0
        for page in range(1, pages + 1):
            data = api.get("/search/code", {"q": q, "per_page": 100, "page": page})
            totals.append(data.get("total_count"))
            batch = data.get("items", [])
            got += len(batch)
            for it in batch:
                items.append((it["repository"]["full_name"], it["path"], bool(it["repository"].get("fork"))))
            time.sleep(api.pause)
            if len(batch) < 100:
                break
        per_query.append({"query": q, "items": got, "total_count_first_page": totals[0] if totals else None,
                          "total_count_last_page": totals[-1] if totals else None})
    unique = sorted(set(items))
    vendored = [x for x in unique if VENDORED.search(x[1])]
    own = [x for x in unique if not VENDORED.search(x[1])]
    own_repos = sorted({r for r, _, _ in own})
    kinds = {"models_and_migrations": 0, "models_only": 0, "migrations_only": 0, "other_files": 0}
    for r in own_repos:
        paths = [p for rr, p, _ in own if rr == r]
        mig = any("/migrations/" in "/" + p for p in paths)
        mod = any(re.search(r"models(\.py|/)", p) for p in paths)
        kinds["models_and_migrations" if mig and mod else "models_only" if mod else "migrations_only" if mig
              else "other_files"] += 1
    counts = {"queries": per_query, "result_items": len(items), "unique_files": len(unique),
              "vendored_files": len(vendored), "vendored_repos": len({r for r, _, _ in vendored}),
              "own_code_files": len(own), "own_code_repos": len(own_repos),
              "own_code_repos_that_are_forks": len({r for r, _, f in own if f}), "own_code_repo_kinds": kinds}
    return counts, own_repos


def _fetch_raw(repo: str, ref: str, path: str, dest: str) -> bool:
    url = "https://raw.githubusercontent.com/{}/{}/{}".format(repo, urllib.parse.quote(ref, safe=""),
                                                              urllib.parse.quote(path))
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read(600_001)
        return _save(data, dest)
    except Exception:
        return False


def _save(data: bytes, dest: str) -> bool:
    if len(data) > 600_000:
        return False
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as fh:
        fh.write(data)
    return True


def _fetch_blob(api: "Api", repo: str, sha: str, dest: str) -> bool:
    """Signed-in read through the API: raw.githubusercontent.com throttles anonymous bulk reads."""
    import base64
    try:
        blob = api.get(f"/repos/{repo}/git/blobs/{sha}")
        return _save(base64.b64decode(blob.get("content") or ""), dest)
    except Exception:
        return False


def wanted(path: str, size: int) -> bool:
    if size > 600_000 or VENDORED.search(path) or "/migrations/" in "/" + path or "node_modules/" in path:
        return False
    if deps.dispatch(path):
        return True
    if not path.endswith(".py"):
        return False
    parts = path.split("/")
    return parts[-1] in WANTED_NAMES or any(p in WANTED_DIRS for p in parts[:-1]) or \
        (parts[-1].startswith("settings") and len(parts) > 1)


def scan_repo(api: Api, repo: str, workdir: str, cache: str | None = None) -> dict:
    """Scan one repository. With `cache`, downloads are kept there (keyed by repository) and reused on the next run."""
    keep = os.path.join(cache, repo.replace("/", "__")) if cache else None
    meta_path = os.path.join(keep, ".d4s-meta.json") if keep else None
    if meta_path and os.path.exists(meta_path):
        with open(meta_path) as fh:
            info, tree = json.load(fh)
    else:
        info = api.get(f"/repos/{repo}")
        ref0 = info.get("default_branch") or "main"
        tree = api.get(f"/repos/{repo}/git/trees/{urllib.parse.quote(ref0, safe='')}", {"recursive": "1"})
        if meta_path:
            os.makedirs(keep, exist_ok=True)
            with open(meta_path, "w") as fh:
                json.dump([info, tree], fh)
    ref = info.get("default_branch") or "main"
    blobs = [(t["path"], t.get("size", 0), t.get("sha")) for t in tree.get("tree", []) if t.get("type") == "blob"]
    pick = [(p, sha) for p, size, sha in blobs if wanted(p, size)]
    pick.sort(key=lambda x: (0 if deps.dispatch(x[0]) else 1 if x[0].endswith(("models.py", "admin.py")) else 2, x[0]))
    pick = pick[:MAX_FILES]
    dest = keep or tempfile.mkdtemp(prefix="d4s-", dir=workdir)
    signed_in = api.use_gh or bool(api.token)
    todo = [x for x in pick if not os.path.exists(os.path.join(dest, x[0]))]
    try:
        with ThreadPoolExecutor(8) as pool:
            got = list(pool.map(lambda x: _fetch_blob(api, repo, x[1], os.path.join(dest, x[0])) if signed_in
                                else _fetch_raw(repo, ref, x[0], os.path.join(dest, x[0])), todo))
        if not all(got):
            # A partial download would scan as "not exposed": count the repository as an error instead. With a
            # cache, the files that did arrive are kept and the next run fetches only the rest.
            raise RuntimeError(f"{got.count(False)} of {len(todo)} files could not be downloaded")
        found = deps.scan(dest)
        state, detail = deps.summary(found)
        vi = report.version_info(found, state, detail)
        proj = astscan.scan(dest)
        routes = report.raster_routes(proj)
        statuses = [rt.status for _, (_, rts) in routes.items() for rt in rts]
        kinds = sorted({rt.kind for _, (_, rts) in routes.items() for rt in rts if rt.status == "exposed"})
        return {
            "archived": bool(info.get("archived")),
            "pushed_year": (info.get("pushed_at") or "")[:4],
            "files_scanned": len(pick),
            "raster_fields": len(routes),
            "exposure": "exposed" if "exposed" in statuses else "review" if "review" in statuses else
                        "hidden" if statuses else "no-route",
            "exposed_by": kinds,
            "editable_false": sum(1 for r, _ in routes.values() if r.editable is False),
            "django_state": vi.state,
            "django_series": ".".join(map(str, vi.series)) if vi.series else "unknown",
            "tree_truncated": bool(tree.get("truncated")),
        }
    finally:
        if not keep:
            shutil.rmtree(dest, ignore_errors=True)


def exposure(api: Api, repos: list[str], workdir: str | None = None, cache: str | None = None) -> dict:
    workdir = workdir or tempfile.gettempdir()
    rows, errors = [], 0
    for i, r in enumerate(repos, 1):
        try:
            rows.append(scan_repo(api, r, workdir, cache))
            x = rows[-1]
            print(f"[{i}/{len(repos)}] {x['files_scanned']} files, {x['raster_fields']} raster field(s), "
                  f"{x['exposure']}, Django {x['django_series']} {x['django_state']}", file=sys.stderr, flush=True)
        except Exception as e:
            errors += 1
            print(f"[{i}/{len(repos)}] error: {type(e).__name__}", file=sys.stderr, flush=True)
        time.sleep(min(api.pause, 1.0))

    def count(key, value=None):
        return sum(1 for x in rows if (x[key] == value if value is not None else x[key]))

    series = {}
    for x in rows:
        series[x["django_series"]] = series.get(x["django_series"], 0) + 1
    by = {}
    for x in rows:
        for k in x["exposed_by"]:
            by[k] = by.get(k, 0) + 1
    return {
        "repos_given": len(repos), "repos_scanned": len(rows), "errors": errors,
        "with_raster_model_found": sum(1 for x in rows if x["raster_fields"]),
        "exposed": count("exposure", "exposed"), "review": count("exposure", "review"),
        "hidden": count("exposure", "hidden"), "no_route": count("exposure", "no-route"),
        "exposed_by_route_kind": dict(sorted(by.items())),
        "repos_with_editable_false": sum(1 for x in rows if x["editable_false"]),
        "django_state": {s: count("django_state", s) for s in ("fixed", "unfixed", "unknown")},
        "django_series": dict(sorted(series.items())),
        "among_repos_with_a_raster_field": {
            "django_state": {s: sum(1 for x in rows if x["raster_fields"] and x["django_state"] == s)
                             for s in ("fixed", "unfixed", "unknown")},
            "django_series": dict(sorted({k: sum(1 for x in rows if x["raster_fields"] and x["django_series"] == k)
                                          for k in {x["django_series"] for x in rows if x["raster_fields"]}}.items())),
            "editable_false": sum(1 for x in rows if x["raster_fields"] and x["editable_false"]),
        },
        "archived": count("archived"),
        "last_push_year": dict(sorted({y: sum(1 for x in rows if x["pushed_year"] == y)
                                       for y in {x["pushed_year"] for x in rows}}.items())),
    }
