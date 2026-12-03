"""What Django fixed on 2 December 2026, and which versions carry the fixes.

Sources: the Django weblog post "Django security releases issued: 6.1.4, 6.0.11, and 5.2.20" (2 Dec 2026), the seven
CVE records published by the Django Software Foundation (DSF) as CNA, and the download page's support table.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

RELEASE_DATE = "2026-12-02"

# Series still supported on 3 Dec 2026 -> first release with the fixes.
FIXED = {(5, 2): (5, 2, 20), (6, 0): (6, 0, 11), (6, 1): (6, 1, 4)}

# End of extended support, from djangoproject.com/download/ (3 Dec 2026).
SUPPORTED_UNTIL = {(5, 2): "April 2028", (6, 0): "April 2027", (6, 1): "December 2027"}

# Unsupported series: last release ever and the day support ended.
UNSUPPORTED = {
    (5, 1): ("5.1.15", "3 December 2025"),
    (5, 0): ("5.0.14", "2 April 2025"),
    (4, 2): ("4.2.30", "7 April 2026"),
    (4, 1): ("4.1.13", "1 December 2023"),
    (4, 0): ("4.0.10", "1 April 2023"),
    (3, 2): ("3.2.25", "1 April 2024"),
}


@dataclass(frozen=True)
class Cve:
    id: str
    nickname: str
    title: str
    django_severity: str  # Django's own scale: high > moderate > low
    cvss31: float
    cvss40: float
    area: str  # "gis", "orm", "templates", "cache", "admin"
    in_4_2_30: str  # what reading Django 4.2.30's code shows (Django did not evaluate 4.2)


CVES = [
    Cve("CVE-2026-124827", "Django4Shell", "Server-side file write via RasterField assignment", "high", 8.8, 8.7,
        "gis", "same assignment code as 5.2.19 (no driver check, field editable by default)"),
    Cve("CVE-2026-132092", "", "SQL injection in range and in lookups", "high", 9.8, 9.3,
        "orm", "same code as 5.2.19 (percent sign allowed in aliases, range ignores extra values)"),
    Cve("CVE-2026-115868", "", "Cross-site scripting in truncatechars_html", "moderate", 6.1, 5.1,
        "templates", "the fixed code does not exist in 4.2.30 (older truncation method); not checked by Django"),
    Cve("CVE-2026-125673", "", "Cache poisoning via dot segments in request paths", "low", 3.7, 6.3,
        "cache", "same build_absolute_uri() code as 5.2.19"),
    Cve("CVE-2026-119642", "", "Admin changelist leak via the pk alias of a OneToOneField", "low", 2.7, 5.1,
        "admin", "same lookup_allowed() check as 5.2.19, with no pk handling"),
    Cve("CVE-2026-127929", "", "Admin changelist leak via reverse relations", "low", 2.7, 5.1,
        "admin", "probably not affected: Django says the flaw came back in 5.0.3"),
    Cve("CVE-2026-132809", "", "Heap buffer overflow in OGRGeometry.wkb for geometries over 4 GB", "low", 5.3, 6.9,
        "gis", "the fixed prototype does not exist in 4.2.30 (it uses OGR_G_WkbSize); not checked by Django"),
]

BY_ID = {c.id: c for c in CVES}

_VERSION = re.compile(r"^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?\s*((?:a|b|rc|\.?dev|\.?post)[\w.]*)?\s*$", re.I)


def parse(text: str) -> tuple[int, int, int, str] | None:
    """'5.2.20' -> (5, 2, 20, ''); '4.2' -> (4, 2, 0, ''); '6.2.dev20261201' -> (6, 2, 0, 'dev...')."""
    m = _VERSION.match(text or "")
    if not m:
        return None
    major, minor, patch, tag = m.groups()
    return int(major), int(minor or 0), int(patch or 0), (tag or "").lstrip(".").lower()


def fmt(v: tuple) -> str:
    return ".".join(str(x) for x in v[:3]) + (v[3] if len(v) > 3 and v[3] else "")


@dataclass
class VersionStatus:
    version: str
    series: str
    fixed: bool | None  # None = can't tell (development version)
    supported: bool
    fix: str  # the release to move to
    note: str


def status(text: str) -> VersionStatus | None:
    v = parse(text)
    if v is None:
        return None
    major, minor, patch, tag = v
    series = (major, minor)
    name = f"{major}.{minor}"
    if series in FIXED:
        need = FIXED[series]
        is_fixed = (major, minor, patch) >= need and not (tag and (major, minor, patch) == need and tag[0] in "abr")
        until = SUPPORTED_UNTIL[series]
        if is_fixed:
            return VersionStatus(fmt(v), name, True, True, fmt(need),
                                 f"has the 2 December fixes; {name} gets security fixes until {until}")
        return VersionStatus(fmt(v), name, False, True, fmt(need),
                             f"upgrade to {fmt(need)} or later; {name} gets security fixes until {until}")
    if series in UNSUPPORTED:
        last, ended = UNSUPPORTED[series]
        return VersionStatus(fmt(v), name, False, False, "5.2.20",
                             f"{name} is unsupported (support ended {ended}; last release {last}): Django will not "
                             f"fix it, upgrade to 5.2.20 or later")
    if (major, minor) > (6, 1) or major >= 2028:
        if tag.startswith("dev") or tag[:1] in ("a", "b", "r"):
            return VersionStatus(fmt(v), name, None, False, "6.1.4",
                                 "pre-release or development version: make sure it includes the 2 December commits")
        return VersionStatus(fmt(v), name, True, True, fmt(v), "released after 2 December 2026")
    return VersionStatus(fmt(v), name, False, False, "5.2.20",
                         f"{name} is long unsupported: Django will not fix it, upgrade to 5.2.20 or later")


# Candidate versions used to test what a version specifier allows.
_FIXED_CANDIDATES = ["5.2.20", "5.2.99", "6.0.11", "6.0.99", "6.1.4", "6.1.99", "6.2.0", "2028.0.0"]
_OLD_CANDIDATES = ["3.2.25", "4.0.10", "4.1.13", "4.2.0", "4.2.11", "4.2.30", "5.0.14", "5.1.15", "5.2.0", "5.2.19",
                   "6.0.0", "6.0.10", "6.1.0", "6.1.3"]

_CLAUSE = re.compile(r"(===|==|~=|!=|<=|>=|<|>|\^|~)?\s*([0-9][0-9A-Za-z.*+!-]*)")


def _cmp_tuple(text: str) -> tuple[int, int, int]:
    v = parse(text.replace("*", "0"))
    return (v[0], v[1], v[2]) if v else (0, 0, 0)


def _clause_ok(op: str, ver: str, cand: str) -> bool:
    c = _cmp_tuple(cand)
    if op in ("==", "===", "") and "*" in ver:
        parts = [p for p in ver.split(".") if p != "*"]
        return [str(x) for x in c[: len(parts)]] == parts
    v = _cmp_tuple(ver)
    nparts = len([p for p in ver.split(".") if p])
    if op in ("==", "===", ""):
        if op == "" and nparts < 3:  # poetry/Pipfile bare "4.2" means exactly that version
            return c[:nparts] == v[:nparts] and all(x == 0 for x in c[nparts:])
        return c == v
    if op == "!=":
        return c != v
    if op == "<":
        return c < v
    if op == "<=":
        return c <= v
    if op == ">":
        return c > v
    if op == ">=":
        return c >= v
    if op == "~=":  # PEP 440 compatible release: drop the last given part for the upper bound
        if nparts < 2:
            return c >= v
        upper = list(v[: nparts - 1])
        upper[-1] += 1
        return c >= v and c[: nparts - 1] < tuple(upper)
    if op == "^":  # poetry caret
        if v[0] > 0:
            return v <= c < (v[0] + 1, 0, 0)
        return v <= c < (0, v[1] + 1, 0)
    if op == "~":  # poetry tilde
        if nparts >= 2:
            return v <= c < (v[0], v[1] + 1, 0)
        return v <= c < (v[0] + 1, 0, 0)
    return False


def spec_allows(spec: str, cand: str) -> bool:
    spec = (spec or "").strip().strip('"').strip("'")
    if spec in ("", "*"):
        return True
    for part in re.split(r"\s*,\s*|\s+(?=[<>=!~^])", spec):
        part = part.strip()
        if not part or part == "*":
            continue
        m = _CLAUSE.fullmatch(part)
        if not m:
            return True  # something we don't understand: don't claim it blocks anything
        if not _clause_ok(m.group(1) or "", m.group(2), cand):
            return False
    return True


def judge_spec(spec: str) -> tuple[str, str]:
    """('exact'|'blocks-fix'|'allows-fix'|'unknown', explanation) for a version specifier such as '>=4.2,<5.0'."""
    s = (spec or "").strip().strip('"').strip("'")
    m = re.fullmatch(r"(?:===?\s*)?(\d+\.\d+(?:\.\d+)?)", s)
    if m and (s.startswith("=") or s.count(".") == 2):
        st = status(m.group(1))
        return "exact", st.note if st else ""
    allows_fixed = [c for c in _FIXED_CANDIDATES if spec_allows(s, c)]
    allows_old = [c for c in _OLD_CANDIDATES if spec_allows(s, c)]
    if not allows_fixed and allows_old:
        newest = max(allows_old, key=_cmp_tuple)
        return "blocks-fix", f"allows nothing newer than about {newest}: no fixed release fits this pin"
    if allows_fixed and allows_old:
        return "allows-fix", "allows fixed and unfixed releases: what you have depends on when it was installed"
    if allows_fixed:
        return "allows-fix", "only allows releases with the fixes"
    return "unknown", "could not tell which releases this allows"
