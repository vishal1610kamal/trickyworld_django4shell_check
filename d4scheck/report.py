"""Turn what deps.py and astscan.py found into one verdict per CVE, with the evidence behind it."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import advisory
from .astscan import Project, is_mti_child
from .deps import Finding

AFFECTED, REVIEW, APPLIES, NOT_FOUND, FIXED = "AFFECTED", "REVIEW", "APPLIES", "NOT FOUND", "FIXED"
ORDER = {AFFECTED: 0, REVIEW: 1, APPLIES: 2, FIXED: 3, NOT_FOUND: 4}
# Django's own admin classes: passed straight to register(), they build the default form with every editable field.
STOCK_ADMINS = {"ModelAdmin", "GISModelAdmin", "GeoModelAdmin", "OSMGeoAdmin"}


@dataclass
class Route:
    kind: str  # admin | inline | modelform | serializer | view | factory | assignment
    name: str
    loc: str
    status: str  # exposed | hidden | review
    why: str
    who: str = ""


@dataclass
class Verdict:
    cve: advisory.Cve
    status: str
    summary: str
    evidence: list[str] = field(default_factory=list)
    todo: list[str] = field(default_factory=list)


@dataclass
class VersionInfo:
    state: str  # fixed | unfixed | unknown
    detail: str
    series: tuple | None


def _exact(f: Finding):
    spec = f.spec.strip()
    if f.kind in ("installed", "lock"):
        return advisory.parse(spec)
    if spec.startswith("=="):
        return advisory.parse(spec.lstrip("=").strip())
    if spec[:1].isdigit() and spec.count(".") == 2:
        return advisory.parse(spec)
    return None


def version_info(found: list[Finding], state: str, detail: str) -> VersionInfo:
    """The Django series in use: from installed metadata, then lock files, then exact or capped pins."""
    for kind in ("installed", "lock", "pin"):
        for f in (x for x in found if x.kind == kind):
            v = _exact(f)
            if v:
                return VersionInfo(state, detail, (v[0], v[1]))
        if kind == "pin":
            for f in (x for x in found if x.kind == kind):
                if advisory.judge_spec(f.spec)[0] == "blocks-fix":
                    for cand in ("5.1.15", "5.0.14", "4.2.30", "4.1.13", "4.0.10", "3.2.25"):
                        if advisory.spec_allows(f.spec, cand):
                            v = advisory.parse(cand)
                            return VersionInfo(state, detail, (v[0], v[1]))
    return VersionInfo(state, detail, None)


def _field_in(fields, name) -> str:
    """'yes', 'no' or 'dynamic' for a fields value of None/'__all__'/list/'dynamic'."""
    if fields == "__all__":
        return "yes"
    if fields == "dynamic":
        return "dynamic"
    if isinstance(fields, list):
        return "yes" if name in fields else "no"
    return "unset"


def _form_route(form, field_name, forms_by_name, depth=0) -> tuple[str, str]:
    if form.kind == "view" and form.form_class:
        target = forms_by_name.get(form.form_class)
        if target and depth < 4:
            st, why = _form_route(target, field_name, forms_by_name, depth + 1)
            return st, f"uses {form.form_class}: {why}"
        return "review", f"uses {form.form_class}, which this scan could not read"
    if field_name in form.read_only:
        return "hidden", "listed as read-only"
    if field_name in form.exclude:
        return "hidden", "excluded"
    inside = _field_in(form.fields, field_name)
    if inside == "yes":
        return "exposed", 'fields = "__all__"' if form.fields == "__all__" else "listed in fields"
    if inside == "no":
        return "hidden", "not listed in fields"
    if inside == "dynamic":
        return "review", "fields are built at run time"
    if form.exclude:
        return "exposed", "only exclude is set, so every other field is included"
    return "review", "no fields or exclude found (perhaps set by a parent class this scan can't see)"


def _admin_route(a, field_name, forms_by_name) -> tuple[str, str]:
    if a.no_write:
        return "hidden", "add and change permissions return False"
    if isinstance(a.readonly, list) and field_name in a.readonly:
        return "hidden", "in readonly_fields"
    if a.readonly == "dynamic":
        return "review", "readonly_fields is built at run time"
    if a.dynamic:
        return "review", f"the admin builds its form in {', '.join(a.dynamic)}()"
    for label, value in (("fields", a.fields), ("fieldsets", a.fieldsets)):
        inside = _field_in(value, field_name)
        if inside == "yes":
            return "exposed", f"listed in {label}"
        if inside == "no":
            return "hidden", f"not listed in {label}"
        if inside == "dynamic":
            return "review", f"{label} is built at run time"
    if field_name in a.exclude:
        return "hidden", "in exclude"
    if a.form:
        form = forms_by_name.get(a.form)
        if form is None:
            return "review", f"uses form {a.form}, which this scan could not read"
        if form.fields is None and not form.exclude:
            return "exposed", f"form {a.form} sets no fields, so the admin uses all fields"
        st, why = _form_route(form, field_name, forms_by_name)
        return st, f"form {a.form}: {why}"
    return "exposed", "default admin form (every editable field)"


def raster_routes(proj: Project) -> dict[tuple[str, str], tuple[object, list[Route]]]:
    forms_by_name = {f.name: f for f in proj.forms}
    out = {}
    raster_names = set()
    for m in proj.models.values():
        if m.abstract:
            continue
        for r in m.raster:
            raster_names.add(r.name)
            routes: list[Route] = []
            for model, admin_cls, loc in proj.registrations:
                if model != m.name:
                    continue
                if admin_cls is None:
                    routes.append(Route("admin", f"{m.name} (default ModelAdmin)", str(loc), "exposed",
                                        "registered without a ModelAdmin: default admin form (every editable field)",
                                        f"staff users with add or change permission on {m.name}"))
                    continue
                a = proj.admins.get(admin_cls)
                if a is None and admin_cls in STOCK_ADMINS:
                    routes.append(Route("admin", f"{m.name} ({admin_cls})", str(loc), "exposed",
                                        f"registered with Django's own {admin_cls}: default admin form "
                                        "(every editable field)",
                                        f"staff users with add or change permission on {m.name}"))
                    continue
                if a is None:
                    routes.append(Route("admin", admin_cls, str(loc), "review",
                                        f"{admin_cls} is not defined in this project (third-party or dynamic)",
                                        f"staff users with add or change permission on {m.name}"))
                    continue
                st, why = _admin_route(a, r.name, forms_by_name)
                routes.append(Route("admin", admin_cls, str(a.loc), st, why,
                                    f"staff users with add or change permission on {m.name}"))
            registered_admins = {admin_cls for _, admin_cls, _ in proj.registrations if admin_cls}
            for a in proj.admins.values():
                if not a.inline or a.model != m.name:
                    continue
                parents = [p for p in proj.admins.values() if a.name in p.inlines and p.name in registered_admins]
                if not parents:
                    continue
                st, why = _admin_route(a, r.name, forms_by_name)
                routes.append(Route("inline", a.name, str(a.loc), st, f"inline in {parents[0].name}: {why}",
                                    "staff users who can edit the parent model"))
            for f in proj.forms:
                if f.model != m.name and not (f.kind == "view" and f.model is None):
                    continue
                if f.kind == "view" and f.model is None:
                    target = forms_by_name.get(f.form_class or "")
                    if not target or target.model != m.name:
                        continue
                st, why = _form_route(f, r.name, forms_by_name)
                if f.kind == "view":
                    who = "logged-in users (a login or permission check is on the class)" if f.login else \
                        "anyone who can reach this view: no login check found on the class"
                elif f.kind == "serializer":
                    who = "anyone who can write to the API endpoints that use it"
                else:
                    who = "anyone who can reach the views that use it"
                routes.append(Route(f.kind, f.name, str(f.loc), st, why, who))
            if r.editable is False:
                for rt in routes:
                    if rt.status != "hidden":
                        rt.status, rt.why = "hidden", "the field sets editable=False, so forms leave it out"
            out[(m.name, r.name)] = (r, routes)
    for attr, loc, from_request in proj.attr_assignments:
        if attr in raster_names and from_request:
            for (model, fname), (r, routes) in out.items():
                if fname == attr:
                    routes.append(Route("assignment", f".{attr} = ...", str(loc), "review",
                                        "assigns request data straight to the field: validate it; even after the fix "
                                        "Django says this can still make the server fetch URLs (request forgery)",
                                        "whoever sends that request"))
                    break
    return out


def verdicts(proj: Project, vi: VersionInfo) -> list[Verdict]:
    fixed = vi.state == "fixed"
    s42 = vi.series is not None and vi.series <= (4, 2)
    gis = "django.contrib.gis" in proj.apps or bool(proj.gis_imports)
    admin_on = "django.contrib.admin" in proj.apps or bool(proj.registrations)
    out = []
    C = advisory.BY_ID

    # CVE-2026-124827 -----------------------------------------------------------------------------------
    routes = raster_routes(proj)
    v = Verdict(C["CVE-2026-124827"], NOT_FOUND, "")
    if not routes:
        v.summary = "no RasterField in this project" + ("" if gis else " (GeoDjango is not enabled)")
    else:
        exposed = [(k, rt) for k, (_, rts) in routes.items() for rt in rts if rt.status == "exposed"]
        review = [(k, rt) for k, (_, rts) in routes.items() for rt in rts if rt.status == "review"]
        explicit = [k for k, (r, _) in routes.items() if r.editable is True]
        for (model, fname), (r, rts) in routes.items():
            ed = {True: "editable=True", False: "editable=False", None: "editable not set"}[r.editable]
            v.evidence.append(f"{r.loc}  {model}.{fname}  ({ed})")
            for rt in rts:
                v.evidence.append(f"    {rt.status.upper():7} {rt.kind:10} {rt.name}  {rt.loc}  {rt.why}"
                                  + (f"  [who: {rt.who}]" if rt.who and rt.status != "hidden" else ""))
            if not rts:
                v.evidence.append("    no admin, form, serializer or view found for this model")
        if fixed:
            if explicit or review or any(rt.kind == "assignment" for _, rt in review):
                v.status, v.summary = REVIEW, ("fixed by your Django version; file writes are blocked, but forms that "
                                               "still take raster input can make the server fetch URLs")
            else:
                v.status, v.summary = FIXED, "fixed by your Django version (RasterField is no longer editable by default)"
        elif exposed:
            v.status = AFFECTED
            v.summary = f"{len(exposed)} form route(s) accept raster input on an unfixed Django"
        elif review:
            v.status = REVIEW
            v.summary = "RasterField found; this scan could not tell whether its forms accept it"
        else:
            v.status = APPLIES
            v.summary = "RasterField found, but no admin, form, serializer or view takes it: upgrade anyway"
        if not fixed:
            v.todo.append("upgrade Django (5.2.20, 6.0.11 or 6.1.4)")
            v.todo.append("until then: add editable=False to each RasterField or exclude it from every admin, form "
                          "and serializer, and limit who can use those forms")
        v.todo.append("run `python3 -m d4scheck traces` on the server to look for files left by an attack")
    if s42 and routes:
        v.evidence.append(f"Django 4.2.30: {v.cve.in_4_2_30}")
    out.append(v)

    # CVE-2026-132092 -----------------------------------------------------------------------------------
    v = Verdict(C["CVE-2026-132092"], NOT_FOUND, "")
    for loc, what in proj.ranges[:12]:
        v.evidence.append(f"{loc}  __range: {what}")
    for name, loc in proj.bilateral[:6]:
        v.evidence.append(f"{loc}  custom bilateral transform {name}")
    for loc, lookup in proj.bilateral_in[:6]:
        v.evidence.append(f"{loc}  __in through a bilateral transform: {lookup}")
    for loc, what in proj.dynamic_names[:12]:
        v.evidence.append(f"{loc}  field or alias names chosen at run time: {what}")
    risky = bool(proj.ranges or proj.bilateral or proj.bilateral_in)
    if fixed:
        v.status, v.summary = FIXED, "fixed by your Django version (range now needs exactly two values)"
    elif proj.dynamic_names and risky:
        v.status = REVIEW
        v.summary = ("both conditions appear: names chosen at run time, and a range or bilateral lookup that "
                     "could get an unexpected number of values")
        v.todo.append("make sure no user input reaches field names, aliases or JSON keys, and that every __range "
                      "gets exactly two values")
    elif proj.dynamic_names or risky:
        v.status = APPLIES
        v.summary = "only one of the two conditions appears: unlikely to be exploitable, but upgrade"
    else:
        v.summary = ("neither condition found (no run-time names in values()/annotate(), no risky __range, no __in "
                     "through a bilateral transform such as __unaccent)")
    if s42:
        v.evidence.append(f"Django 4.2.30: {v.cve.in_4_2_30}")
    out.append(v)

    # CVE-2026-115868 -----------------------------------------------------------------------------------
    v = Verdict(C["CVE-2026-115868"], NOT_FOUND, "")
    for loc, tag in proj.templates_attr[:12]:
        v.evidence.append(f"{loc}  truncatechars_html inside a <{tag}> attribute")
    for loc in proj.truncator_html[:6]:
        v.evidence.append(f"{loc}  Truncator(...).chars(..., html=True): check where the result is printed")
    risky = bool(proj.templates_attr or proj.truncator_html)
    if fixed:
        v.status, v.summary = FIXED, "fixed by your Django version"
    elif risky and s42:
        v.status = APPLIES
        v.summary = ("truncated HTML is printed inside an HTML attribute (or may be); Django 4.2 has older "
                     "truncation code that this fix doesn't touch and that Django didn't check")
    elif risky:
        v.status = REVIEW
        v.summary = ("truncated HTML is printed inside an HTML attribute (or may be): text exactly as long as the "
                     "limit could break out of it")
    elif proj.templates_any:
        v.summary = (f"truncatechars_html used {len(proj.templates_any)} time(s), none inside an HTML attribute, "
                     "which the flaw needs")
    else:
        v.summary = "truncatechars_html and Truncator.chars(html=True) not found"
    out.append(v)

    # CVE-2026-125673 -----------------------------------------------------------------------------------
    v = Verdict(C["CVE-2026-125673"], NOT_FOUND, "")
    mw = [m for m in proj.middleware if m.startswith("django.middleware.cache.")]
    for m in mw:
        v.evidence.append(f"{proj.middleware[m]}  {m}")
    for loc in proj.cache_page[:8]:
        v.evidence.append(f"{loc}  cache_page()")
    if mw or proj.cache_page:
        v.status = FIXED if fixed else APPLIES
        v.summary = ("uses Django's page cache" + ("; fixed by your version" if fixed else
                     ": whether it can be poisoned depends on your URL patterns and proxy (low)"))
        v.todo.append("after upgrading, clear the cache: Django does not throw away entries cached before the fix")
    else:
        v.summary = "no cache middleware or cache_page() found"
    if s42 and (mw or proj.cache_page):
        v.evidence.append(f"Django 4.2.30: {v.cve.in_4_2_30}")
    out.append(v)

    # CVE-2026-119642 -----------------------------------------------------------------------------------
    v = Verdict(C["CVE-2026-119642"], NOT_FOUND, "")
    registered = {m for m, _, _ in proj.registrations}
    hits = []
    for name in sorted(registered):
        m = proj.models.get(name)
        if not m:
            continue
        if m.o2o_pk:
            hits.append(f"{m.o2o_pk[0][1]}  {name}.{m.o2o_pk[0][0]} is a OneToOneField primary key")
        elif is_mti_child(proj, m):
            hits.append(f"{m.loc}  {name} uses multi-table inheritance (its primary key is a OneToOneField)")
    v.evidence.extend(hits[:12])
    if hits:
        v.status = FIXED if fixed else APPLIES
        v.summary = ("fixed by your version" if fixed else
                     "staff with view permission could read data from the related model (low)")
    else:
        v.summary = "no admin-registered model with a OneToOneField primary key or multi-table inheritance"
    out.append(v)

    # CVE-2026-127929 -----------------------------------------------------------------------------------
    v = Verdict(C["CVE-2026-127929"], NOT_FOUND, "")
    if proj.registrations:
        v.evidence.append(f"{len(registered)} model(s) registered in the admin")
        if fixed:
            v.status, v.summary = FIXED, "fixed by your version"
        elif s42:
            v.summary = "Django 4.2 should not be affected: Django says this came back in 5.0.3"
        else:
            v.status = APPLIES
            v.summary = "staff with view permission could read values through reverse relations (low)"
    else:
        v.summary = "admin not in use" if not admin_on else "no admin registrations found"
    out.append(v)

    # CVE-2026-132809 -----------------------------------------------------------------------------------
    v = Verdict(C["CVE-2026-132809"], NOT_FOUND, "")
    for loc in proj.ogr[:6]:
        v.evidence.append(f"{loc}  OGR geometry wrapper (OGRGeometry, DataSource or LayerMapping)")
    if proj.ogr:
        v.status = FIXED if fixed else APPLIES
        v.summary = "fixed by your version" if fixed else "matters only for single geometries over 4 GB (low)"
    else:
        v.summary = "no OGRGeometry, DataSource or LayerMapping use found" + ("" if gis else " (GeoDjango is not enabled)")
    if s42 and proj.ogr:
        v.evidence.append(f"Django 4.2.30: {v.cve.in_4_2_30}")
    out.append(v)
    return out


def exit_code(vs: list[Verdict], vi: VersionInfo) -> int:
    if any(v.status == AFFECTED for v in vs):
        return 2
    if any(v.status == REVIEW for v in vs) or (vi.state != "fixed" and any(v.status == APPLIES for v in vs)):
        return 1
    return 0
