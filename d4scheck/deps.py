"""Find which Django version a project asks for or has installed, by reading files only.

Nothing here imports Django or runs the project's Python: starting an interpreter in a virtualenv would itself run
any sitecustomize.py or .pth file planted there, which is exactly what an attack on this flaw leaves behind.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

from . import advisory

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
             "bower_components", ".idea", ".vscode"}
VENV_MARKERS = ("pyvenv.cfg",)

# "django" as its own distribution name, not django-filter, djangorestframework or django_extensions.
_NAME = r"(?<![\w.-])[Dd][Jj][Aa][Nn][Gg][Oo](?![\w.-])"
_SPEC = r"((?:===|==|~=|!=|<=|>=|<|>)\s*[0-9][0-9A-Za-z.*+!-]*(?:\s*,\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[0-9][0-9A-Za-z.*+!-]*)*)"
REQ_LINE = re.compile(_NAME + r"\s*(?:\[[^\]]*\])?\s*\(?\s*" + _SPEC)
REQ_BARE = re.compile(r"^\s*" + _NAME + r"\s*(?:\[[^\]]*\])?\s*(?:;.*)?(?:#.*)?$")
TOML_KEY = re.compile(r"^\s*['\"]?" + _NAME + r"['\"]?\s*=\s*(.+)$")
CONDA = re.compile(r"^\s*-\s*" + _NAME + r"\s*(?:(==|=|>=|<=|<|>)\s*([0-9][\w.*]*))?\s*$")
PIP_INSTALL = re.compile(r"pip3?\s+install\b.*?" + _NAME + r"\s*(==|>=|~=|<=|<|>)\s*([0-9][\w.*]*)")


@dataclass
class Finding:
    path: str
    line: int
    kind: str  # "pin" (a file asks for a version), "lock" (a lock file records one), "installed" (metadata on disk)
    spec: str
    verdict: str = ""
    note: str = ""
    extra: dict = field(default_factory=dict)


def _judge(f: Finding) -> Finding:
    if f.kind in ("lock", "installed"):
        st = advisory.status(f.spec)
        f.verdict = "unknown" if st is None else ("fixed" if st.fixed else ("unknown" if st.fixed is None else "unfixed"))
        f.note = st.note if st else "could not read the version"
    else:
        verdict, note = advisory.judge_spec(f.spec)
        if verdict == "exact":
            st = advisory.status(f.spec.lstrip("=").strip())
            verdict = "unknown" if st is None else ("fixed" if st.fixed else ("unknown" if st.fixed is None else "unfixed"))
        f.verdict, f.note = verdict, note
    return f


def walk(root: str, skip_venvs: bool = True):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if skip_venvs:
            dirnames[:] = [d for d in dirnames if not os.path.exists(os.path.join(dirpath, d, "pyvenv.cfg"))
                           and d not in ("site-packages", "dist-packages")]
        for name in sorted(filenames):
            yield os.path.join(dirpath, name)


def _read(path: str, limit: int = 2_000_000) -> str | None:
    try:
        if os.path.getsize(path) > limit:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _rel(root: str, path: str) -> str:
    return os.path.relpath(path, root)


def _toml_value_spec(value: str) -> str | None:
    value = value.strip().rstrip(",")
    m = re.match(r"""^(['"])(.*?)\1""", value)
    if m:
        return m.group(2)
    m = re.search(r"""version\s*=\s*(['"])(.*?)\1""", value)
    if m:
        return m.group(2)
    return None


def scan_requirement_text(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        m = REQ_LINE.search(line)
        if m:
            out.append(Finding(rel, i, "pin", m.group(1).replace(" ", "")))
        elif REQ_BARE.match(line):
            out.append(Finding(rel, i, "pin", "*", note="no version given"))
    return out


def scan_pyproject(rel: str, text: str) -> list[Finding]:
    out = []
    section = ""
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("["):
            section = line.strip("[] ").lower()
            continue
        if not line or line.startswith("#"):
            continue
        # PEP 621 / PEP 735 / setuptools arrays: "Django>=5.2,<6"
        for s in re.findall(r"""['"]([^'"]*)['"]""", line):
            m = REQ_LINE.search(s)
            if m:
                out.append(Finding(rel, i, "pin", m.group(1).replace(" ", "")))
            elif re.fullmatch(r"\s*" + _NAME + r"\s*(?:\[[^\]]*\])?\s*", s):
                out.append(Finding(rel, i, "pin", "*", note="no version given"))
        # poetry: django = "^4.2" or django = {version = "^4.2"}
        if "dependencies" in section or section.startswith("tool.poetry"):
            m = TOML_KEY.match(line)
            if m:
                spec = _toml_value_spec(m.group(1))
                if spec is not None:
                    out.append(Finding(rel, i, "pin", spec.replace(" ", "")))
    return out


def scan_pipfile(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        m = TOML_KEY.match(raw)
        if m:
            spec = _toml_value_spec(m.group(1))
            if spec is not None:
                out.append(Finding(rel, i, "pin", spec.replace(" ", "")))
    return out


def scan_toml_lock(rel: str, text: str) -> list[Finding]:
    """poetry.lock, uv.lock, pdm.lock: [[package]] blocks with name and version."""
    out = []
    lines = text.splitlines()
    for i, raw in enumerate(lines, 1):
        if re.match(r'^\s*name\s*=\s*"[Dd]jango"\s*$', raw):
            for j in range(i, min(i + 4, len(lines))):
                m = re.match(r'^\s*version\s*=\s*"([^"]+)"', lines[j])
                if m:
                    out.append(Finding(rel, j + 1, "lock", m.group(1)))
                    break
    return out


def scan_pipfile_lock(rel: str, text: str) -> list[Finding]:
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for group in ("default", "develop"):
        pkg = (data.get(group) or {}).get("django")
        if isinstance(pkg, dict) and isinstance(pkg.get("version"), str):
            ver = pkg["version"].lstrip("=")
            line = next((n for n, l in enumerate(text.splitlines(), 1) if re.search(r'"django"\s*:', l)), 0)
            out.append(Finding(rel, line, "lock", ver))
    return out


def scan_conda(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        m = CONDA.match(raw)
        if m:
            op, ver = m.groups()
            spec = "*" if not ver else (("==" if op in ("=", "==") else op) + ver)
            out.append(Finding(rel, i, "pin", spec))
        else:
            m = REQ_LINE.search(raw)
            if m and raw.strip().startswith("-"):
                out.append(Finding(rel, i, "pin", m.group(1).replace(" ", "")))
    return out


def scan_dockerfile(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        for m in PIP_INSTALL.finditer(raw):
            out.append(Finding(rel, i, "pin", m.group(1) + m.group(2)))
    return out


def dispatch(path: str) -> str | None:
    name = os.path.basename(path)
    low = name.lower()
    if low in ("poetry.lock", "uv.lock", "pdm.lock"):
        return "toml_lock"
    if low == "pipfile.lock":
        return "pipfile_lock"
    if low == "pipfile":
        return "pipfile"
    if low == "pyproject.toml":
        return "pyproject"
    if low in ("environment.yml", "environment.yaml", "conda.yml", "conda.yaml"):
        return "conda"
    if low.startswith("dockerfile") or low.endswith(".dockerfile"):
        return "dockerfile"
    if low in ("setup.cfg", "setup.py"):
        return "requirements"
    in_req_dir = "/requirements/" in "/" + path.replace(os.sep, "/").lower()
    if low.endswith((".txt", ".in")) and ("requirement" in low or "constraint" in low or in_req_dir):
        return "requirements"
    return None


SCANNERS = {
    "toml_lock": scan_toml_lock,
    "pipfile_lock": scan_pipfile_lock,
    "pipfile": scan_pipfile,
    "pyproject": scan_pyproject,
    "conda": scan_conda,
    "dockerfile": scan_dockerfile,
    "requirements": scan_requirement_text,
}


def installed_versions(site_dirs: list[str], root: str) -> list[Finding]:
    """Read Version: from Django's .dist-info/METADATA or .egg-info/PKG-INFO in the given site-packages folders."""
    out = []
    for sd in site_dirs:
        try:
            names = sorted(os.listdir(sd))
        except OSError:
            continue
        for name in names:
            if not re.match(r"^[Dd]jango-[0-9].*\.(dist-info|egg-info)$", name):
                continue
            meta = os.path.join(sd, name, "METADATA" if name.endswith("dist-info") else "PKG-INFO")
            text = _read(meta) or ""
            m = re.search(r"^Version:\s*(\S+)", text, re.M)
            if m:
                where = sd.replace(os.sep, "/")
                distro = "/dist-packages" in where or where.startswith("/usr/lib/python3/")
                f = Finding(_rel(root, meta) if meta.startswith(root) else meta, 0, "installed", m.group(1))
                f.extra["distro_package"] = distro
                out.append(_judge(f))
                if distro:
                    out[-1].note += ("; installed by the Linux distribution, which may have added fixes without "
                                     "changing the version number: check its security tracker")
    return out


def find_site_dirs(root: str, venvs: list[str] | None = None) -> list[str]:
    """site-packages folders of virtualenvs inside the project (.venv, venv, env...) plus any given with --venv."""
    cands = list(venvs or [])
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        p = os.path.join(root, name)
        if os.path.isfile(os.path.join(p, "pyvenv.cfg")):
            cands.append(p)
    out = []
    for v in cands:
        if os.path.basename(v.rstrip("/")) in ("site-packages", "dist-packages"):
            out.append(v)
            continue
        for libdir in ("lib", "lib64", "Lib"):
            base = os.path.join(v, libdir)
            if not os.path.isdir(base):
                continue
            if libdir == "Lib":
                out.append(os.path.join(base, "site-packages"))
            for py in sorted(os.listdir(base)):
                sp = os.path.join(base, py, "site-packages")
                if py.startswith("python") and os.path.isdir(sp):
                    out.append(sp)
    seen = []
    for o in out:
        if os.path.isdir(o) and o not in seen:
            seen.append(o)
    return seen


def scan(root: str, venvs: list[str] | None = None) -> list[Finding]:
    root = os.path.abspath(root)
    out = []
    for path in walk(root):
        kind = dispatch(path)
        if not kind:
            continue
        text = _read(path)
        if text is None:
            continue
        for f in SCANNERS[kind](_rel(root, path), text):
            out.append(_judge(f))
    out.extend(installed_versions(find_site_dirs(root, venvs), root))
    return out


def summary(findings: list[Finding]) -> tuple[str, str]:
    """One verdict for the project: installed metadata beats lock files, which beat loose pins."""
    for kind in ("installed", "lock", "pin"):
        group = [f for f in findings if f.kind == kind]
        if not group:
            continue
        if any(f.verdict == "unfixed" for f in group):
            worst = next(f for f in group if f.verdict == "unfixed")
            return "unfixed", f"{worst.path}:{worst.line} {worst.spec}: {worst.note}"
        if any(f.verdict == "blocks-fix" for f in group):
            worst = next(f for f in group if f.verdict == "blocks-fix")
            return "unfixed", f"{worst.path}:{worst.line} Django{worst.spec}: {worst.note}"
        if kind != "pin" and all(f.verdict == "fixed" for f in group):
            return "fixed", f"{group[0].path} {group[0].spec}: {group[0].note}"
        if kind == "pin" and all(f.verdict in ("fixed",) for f in group):
            return "fixed", f"{group[0].path}:{group[0].line} {group[0].spec}: {group[0].note}"
        if kind == "pin":
            f = group[0]
            return "unknown", f"{f.path}:{f.line} Django{f.spec if f.spec != '*' else ' (no version)'}: {f.note}"
    return "unknown", "no Django requirement, lock file or installed copy found"
