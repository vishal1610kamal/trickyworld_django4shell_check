"""Command line: scan, traces, versions, census."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys

from . import __version__, advisory, astscan, deps, report, traces

HEAD = f"d4scheck {__version__}: Django's 2 December 2026 security release (Django4Shell and six more), read-only"


def _print_versions(out=None):
    out = out or sys.stdout
    print("Fixed releases (2 December 2026):", file=out)
    for series, fix in sorted(advisory.FIXED.items()):
        print(f"  Django {series[0]}.{series[1]:<3} -> {advisory.fmt(fix):8} supported until "
              f"{advisory.SUPPORTED_UNTIL[series]}", file=out)
    print("No fix (unsupported):", file=out)
    for series, (last, ended) in sorted(advisory.UNSUPPORTED.items(), reverse=True):
        print(f"  Django {series[0]}.{series[1]:<3} last release {last:7} support ended {ended}", file=out)
    print("\nThe seven CVEs (Django's own severity, then CVSS 3.1 / 4.0 from the CVE records):", file=out)
    for c in advisory.CVES:
        nick = f" ({c.nickname})" if c.nickname else ""
        print(f"  {c.id:16} {c.django_severity:8} {c.cvss31:>4} / {c.cvss40:<4} {c.title}{nick}", file=out)


def cmd_versions(args) -> int:
    if args.json:
        json.dump({"fixed": {f"{a}.{b}": advisory.fmt(v) for (a, b), v in advisory.FIXED.items()},
                   "unsupported": {f"{a}.{b}": {"last": l, "ended": e} for (a, b), (l, e) in
                                   advisory.UNSUPPORTED.items()},
                   "cves": [dataclasses.asdict(c) for c in advisory.CVES]}, sys.stdout, indent=1)
        print()
        return 0
    if args.version:
        st = advisory.status(args.version)
        if st is None:
            print(f"can't read {args.version!r} as a Django version")
            return 1
        print(f"Django {st.version}: {st.note}")
        return 0 if st.fixed else 1
    _print_versions()
    return 0


def cmd_scan(args) -> int:
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print(f"not a folder: {args.path}", file=sys.stderr)
        return 3
    found = deps.scan(root, args.venv)
    state, detail = deps.summary(found)
    vi = report.version_info(found, state, detail)
    proj = astscan.scan(root)
    vs = report.verdicts(proj, vi)
    code = report.exit_code(vs, vi)
    if args.json:
        json.dump({
            "tool": HEAD, "project": root, "exit_code": code,
            "django": {"state": vi.state, "detail": vi.detail,
                       "series": ".".join(map(str, vi.series)) if vi.series else None,
                       "evidence": [dataclasses.asdict(f) for f in found]},
            "geodjango": "django.contrib.gis" in proj.apps or bool(proj.gis_imports),
            "python_files": proj.files, "unparsed": proj.unparsed,
            "verdicts": [{"cve": v.cve.id, "title": v.cve.title, "django_severity": v.cve.django_severity,
                          "status": v.status, "summary": v.summary, "evidence": v.evidence, "todo": v.todo}
                         for v in vs],
        }, sys.stdout, indent=1)
        print()
        return code
    print(HEAD)
    print(f"Project: {args.path}  ({proj.files} Python files read; nothing was imported or run)")
    label = {"fixed": "FIXED", "unfixed": "NOT FIXED", "unknown": "UNKNOWN"}[vi.state]
    print(f"Django: {label}: {vi.detail}")
    for f in found[: args.max_evidence]:
        spec = f.spec if f.kind != "pin" else f"Django{f.spec}"
        print(f"   {f.kind:9} {f.path}{':' + str(f.line) if f.line else ''}  {spec}")
    gis = "django.contrib.gis" in proj.apps
    where = f" ({proj.apps['django.contrib.gis']})" if gis else ""
    print(f"GeoDjango: {'enabled' + where if gis else 'imports found' if proj.gis_imports else 'not enabled'}")
    if proj.unparsed:
        print(f"Could not parse {len(proj.unparsed)} file(s): {', '.join(proj.unparsed[:5])}")
    print()
    for v in sorted(vs, key=lambda x: report.ORDER[x.status]):
        nick = f" {v.cve.nickname}" if v.cve.nickname else ""
        print(f"[{v.status}] {v.cve.id}{nick}: {v.cve.title} (Django severity {v.cve.django_severity})")
        print(f"    {v.summary}")
        for e in v.evidence[: args.max_evidence]:
            print(f"      {e}")
        if len(v.evidence) > args.max_evidence:
            print(f"      ... {len(v.evidence) - args.max_evidence} more (use --json for all)")
        for t in v.todo:
            print(f"    -> {t}")
    print()
    if vi.series and vi.series <= (5, 1):
        print("Your Django series gets no fix from Django. Upgrade one feature release at a time to 5.2 (LTS):")
        print("   4.2.30 -> 5.0.14 -> 5.1.15 -> 5.2.20, running `python -Wa manage.py test` at each step.")
        print("   Django 5.2 needs Python 3.10+ and PostgreSQL 14+ (PostGIS 3.1+, GDAL 3.1+ for GeoDjango).")
    print("Exit code", code, "(0 nothing to fix, 1 review or upgrade, 2 affected)")
    return code


def cmd_traces(args) -> int:
    hits = traces.check(args.paths, args.since)
    if args.json:
        json.dump([dataclasses.asdict(h) for h in hits], sys.stdout, indent=1)
        print()
    else:
        print(HEAD)
        print("Looking for files an attack on the RasterField flaw could leave (read-only):", ", ".join(args.paths))
        if not hits:
            print("Nothing found. That is not proof: other drivers leave other files, and files can be deleted.")
        for h in hits:
            print(f"[{h.level}] {h.path}  ({h.mtime})\n    {h.why}")
    return 2 if any(h.level == "HIGH" for h in hits) else 1 if any(h.level == "MEDIUM" for h in hits) else 0


def cmd_census(args) -> int:
    from . import census
    if args.ipv4:
        census.prefer_ipv4()
    api = census.Api(use_gh=args.gh, token=os.environ.get(args.token_env), pause=args.pause)
    if args.step == "search":
        if not args.gh and not api.token:
            print(f"set {args.token_env} or pass --gh (GitHub's code search needs a signed-in user)", file=sys.stderr)
            return 3
        counts, repos = census.search(api, args.pages)
        if args.repos_out:
            with open(args.repos_out, "w") as fh:
                fh.write("\n".join(repos) + "\n")
            print(f"wrote {len(repos)} repository names to {args.repos_out} (keep it private)", file=sys.stderr)
        json.dump(counts, sys.stdout, indent=1)
        print()
        return 0
    with open(args.repos_file) as fh:
        repos = [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    json.dump(census.exposure(api, repos, args.workdir, args.cache), sys.stdout, indent=1)
    print()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m d4scheck", description=HEAD)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="check a Django project folder (reads files only)")
    s.add_argument("path")
    s.add_argument("--venv", action="append", default=[],
                   help="a virtualenv or site-packages folder to read the installed Django version from")
    s.add_argument("--json", action="store_true")
    s.add_argument("--max-evidence", type=int, default=8)
    s.set_defaults(func=cmd_scan)

    t = sub.add_parser("traces", help="look for files an attack could leave (project, virtualenv, site-packages)")
    t.add_argument("paths", nargs="+")
    t.add_argument("--since", help="also list .py files changed since this date (YYYY-MM-DD)")
    t.add_argument("--json", action="store_true")
    t.set_defaults(func=cmd_traces)

    v = sub.add_parser("versions", help="fixed releases, support dates and the seven CVEs")
    v.add_argument("version", nargs="?", help="check one version, e.g. 4.2.11")
    v.add_argument("--json", action="store_true")
    v.set_defaults(func=cmd_versions)

    c = sub.add_parser("census", help="count public GitHub code using RasterField (counts only)")
    c.add_argument("step", choices=["search", "exposure"])
    c.add_argument("--gh", action="store_true", help="call the API through the gh CLI instead of a token")
    c.add_argument("--token-env", default="GITHUB_TOKEN")
    c.add_argument("--pages", type=int, default=10)
    c.add_argument("--pause", type=float, default=7.0, help="seconds between search calls (limit: 10 a minute)")
    c.add_argument("--repos-out", help="search: also save repository names here (private use only)")
    c.add_argument("--repos-file", help="exposure: file with one owner/name per line")
    c.add_argument("--workdir", help="exposure: where temporary downloads go (deleted after each repo)")
    c.add_argument("--cache", help="exposure: keep downloads in this private folder and reuse them on the next run")
    c.add_argument("--ipv4", action="store_true", help="use IPv4 only for downloads")
    c.set_defaults(func=cmd_census)

    args = ap.parse_args(argv)
    if args.cmd == "census" and args.step == "exposure" and not args.repos_file:
        ap.error("exposure needs --repos-file")
    return args.func(args)
