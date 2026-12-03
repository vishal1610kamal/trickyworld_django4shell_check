"""Look for files an attack on the RasterField flaw could leave behind. Read-only: it lists, never opens code.

What it checks, and why:
- sitecustomize.py / usercustomize.py: Python runs them at start-up when they sit on sys.path. The researcher's
  write-up and Snyk both name them as the way a file write becomes code execution.
- .pth files in site-packages that no installed package owns: Python also runs "import" lines in .pth files at
  start-up.
- .hdr and .prj files next to code: GDAL's EHdr driver (the one the researcher names) writes a .hdr header next to
  every file it creates, and a .prj file when the raster has a spatial reference, which Django's dict input
  requires. Same base name, so sitecustomize.py would come with sitecustomize.hdr and sitecustomize.prj.
- code files in upload and static folders.
A clean result is not proof: other GDAL drivers leave other traces, and an attacker can delete files.
"""

from __future__ import annotations

import datetime as dt
import os
from dataclasses import dataclass

from .deps import SKIP_DIRS

STARTUP_FILES = {"sitecustomize.py", "usercustomize.py"}
CODE_EXT = {".py", ".pyc", ".pth", ".sh", ".php", ".pl", ".cgi", ".so", ".js", ".html", ".cfg", ".ini", ".toml",
            ".json", ".conf", ".txt", ".yaml", ".yml", ".env"}
UPLOAD_DIRS = {"media", "uploads", "upload", "static", "staticfiles", "static_root", "collected_static", "public"}
UPLOAD_BAD_EXT = {".py", ".pyc", ".pth", ".sh", ".php", ".pl", ".cgi", ".so"}
ESRI_HDR_KEYS = ("BYTEORDER", "LAYOUT", "NROWS", "NCOLS", "NBANDS", "NBITS")


@dataclass
class Hit:
    level: str  # HIGH | MEDIUM | INFO
    path: str
    why: str
    mtime: str


def _mtime(path: str) -> str:
    try:
        return dt.datetime.fromtimestamp(os.path.getmtime(path), dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except OSError:
        return "?"


def _owned_files(site_dir: str) -> set[str]:
    """Files that installed packages list in their RECORD (or installed-files.txt)."""
    owned = set()
    try:
        entries = os.listdir(site_dir)
    except OSError:
        return owned
    for name in entries:
        record = None
        if name.endswith(".dist-info"):
            record = os.path.join(site_dir, name, "RECORD")
        elif name.endswith(".egg-info"):
            record = os.path.join(site_dir, name, "installed-files.txt")
        if not record or not os.path.isfile(record):
            continue
        base = site_dir if name.endswith(".dist-info") else os.path.join(site_dir, name)
        try:
            with open(record, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    rel = line.split(",", 1)[0].strip()
                    if rel:
                        owned.add(os.path.normpath(os.path.join(base, rel)))
        except OSError:
            continue
    return owned


def _looks_esri_header(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(600).decode("ascii", "replace").upper()
    except OSError:
        return False
    return sum(k in head for k in ESRI_HDR_KEYS) >= 2


def _is_site_dir(path: str) -> bool:
    return os.path.basename(path) in ("site-packages", "dist-packages")


def check(paths: list[str], since: str | None = None) -> list[Hit]:
    hits: list[Hit] = []
    since_ts = None
    if since:
        since_ts = dt.datetime.strptime(since, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc).timestamp()
    owned_cache: dict[str, set[str]] = {}
    for root in paths:
        root = os.path.abspath(root)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            site = None
            p = dirpath
            while p and p != os.path.dirname(p):
                if _is_site_dir(p):
                    site = p
                    break
                p = os.path.dirname(p)
            if site and site not in owned_cache:
                owned_cache[site] = _owned_files(site)
            owned = owned_cache.get(site, set())
            parts = set(os.path.relpath(dirpath, root).replace(os.sep, "/").split("/"))
            names = set(filenames)
            for name in sorted(filenames):
                path = os.path.join(dirpath, name)
                low = name.lower()
                stem, ext = os.path.splitext(low)
                if name in STARTUP_FILES:
                    if site and os.path.normpath(path) in owned:
                        hits.append(Hit("INFO", path, f"{name} installed by a package (listed in its RECORD)",
                                        _mtime(path)))
                    else:
                        hits.append(Hit("HIGH", path, f"{name}: Python runs this at start-up; no package owns it",
                                        _mtime(path)))
                elif ext == ".pth" and site and dirpath == site and os.path.normpath(path) not in owned:
                    hits.append(Hit("MEDIUM", path, "a .pth file no installed package owns (Python runs its "
                                                    "import lines at start-up)", _mtime(path)))
                elif ext in (".hdr", ".prj"):
                    siblings = [n for n in names if n.lower() != low and os.path.splitext(n.lower())[0] == stem
                                and os.path.splitext(n.lower())[1] in CODE_EXT]
                    esri = ext == ".hdr" and _looks_esri_header(path)
                    in_code_dir = bool(site) or "__init__.py" in names or "manage.py" in names
                    if siblings:
                        hits.append(Hit("HIGH", path, f"GDAL-style {ext} file next to {', '.join(sorted(siblings))}"
                                        + (" (ESRI raster header)" if esri else ""), _mtime(path)))
                    elif in_code_dir and (esri or ext == ".hdr"):
                        hits.append(Hit("MEDIUM", path, f"{ext} file in a code folder"
                                        + (" (ESRI raster header)" if esri else ""), _mtime(path)))
                if parts & UPLOAD_DIRS and ext in UPLOAD_BAD_EXT and not site:
                    hits.append(Hit("MEDIUM", path, "code file inside an upload or static folder", _mtime(path)))
                if since_ts and ext == ".py" and not site:
                    try:
                        if os.path.getmtime(path) >= since_ts:
                            hits.append(Hit("INFO", path, f"Python file changed since {since}", _mtime(path)))
                    except OSError:
                        pass
    order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    return sorted(hits, key=lambda h: (order[h.level], h.path))
