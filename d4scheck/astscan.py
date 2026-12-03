"""Read a project's Python files with the ast module and collect what the seven December 2026 fixes depend on.

Parsing is not importing: no project code runs. The results are evidence (file and line) for a person to review.
Static reading has limits, which the report states: dynamic admin methods, forms built at run time and fields
added by third-party packages can't be followed.
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field

from .deps import SKIP_DIRS

FORM_BASE_SUFFIXES = ("ModelForm",)
SERIALIZER_BASE_SUFFIXES = ("ModelSerializer",)  # ModelSerializer, HyperlinkedModelSerializer, GeoFeatureModelSerializer
EDIT_VIEW_BASES = ("CreateView", "UpdateView", "CreateAPIView", "UpdateAPIView", "ListCreateAPIView",
                   "RetrieveUpdateAPIView", "RetrieveUpdateDestroyAPIView", "ModelViewSet")
LOGIN_MIXINS = ("LoginRequiredMixin", "PermissionRequiredMixin", "UserPassesTestMixin", "StaffuserRequiredMixin",
                "SuperuserRequiredMixin", "AccessMixin")
ADMIN_BASE_SUFFIXES = ("ModelAdmin", "GISModelAdmin", "OSMGeoAdmin", "GeoModelAdmin", "LeafletGeoAdmin")
INLINE_BASE_SUFFIXES = ("TabularInline", "StackedInline", "InlineModelAdmin", "GenericTabularInline",
                        "GenericStackedInline")
QUERY_NAME_METHODS = {"values", "values_list", "annotate", "alias", "aggregate", "order_by"}
OGR_NAMES = {"OGRGeometry", "DataSource", "LayerMapping"}  # GeoDjango's GDAL/OGR wrappers that hand out OGRGeometry
NOT_MODEL_SUFFIXES = ("Admin", "Form", "Serializer", "View", "ViewSet", "Inline", "Filter", "Mixin", "Test",
                      "TestCase", "Factory", "Resource", "Schema", "Config", "Command")


@dataclass
class Loc:
    path: str
    line: int

    def __str__(self):
        return f"{self.path}:{self.line}"


@dataclass
class RasterFieldDef:
    model: str
    name: str
    editable: bool | None  # None = not set (default: editable before the fix, not editable after it)
    loc: Loc


@dataclass
class ClassInfo:
    name: str
    loc: Loc
    bases: list[str]
    assigns: dict
    meta: dict
    methods: dict
    decorators: list
    raster: list[RasterFieldDef] = field(default_factory=list)
    o2o_pk: list[tuple[str, Loc]] = field(default_factory=list)
    in_migrations: bool = False


@dataclass
class ModelDef:
    name: str
    loc: Loc
    bases: list[str]
    abstract: bool = False
    proxy: bool = False
    raster: list[RasterFieldDef] = field(default_factory=list)
    o2o_pk: list[tuple[str, Loc]] = field(default_factory=list)


@dataclass
class FormDef:
    """A ModelForm, a DRF ModelSerializer, a generic edit view or a *formset_factory() call."""
    kind: str  # "modelform" | "serializer" | "view" | "factory"
    name: str
    loc: Loc
    model: str | None
    fields: object = None  # None (not set), "__all__", list[str], or "dynamic"
    exclude: list[str] = field(default_factory=list)
    read_only: list[str] = field(default_factory=list)
    form_class: str | None = None
    login: bool = False
    bases: list[str] = field(default_factory=list)


@dataclass
class AdminDef:
    name: str
    loc: Loc
    model: str | None = None  # set for inlines
    inline: bool = False
    fields: object = None
    fieldsets: object = None
    exclude: list[str] = field(default_factory=list)
    readonly: object = None
    form: str | None = None
    inlines: list[str] = field(default_factory=list)
    dynamic: list[str] = field(default_factory=list)
    no_write: bool = False


@dataclass
class Project:
    root: str
    files: int = 0
    unparsed: list[str] = field(default_factory=list)
    classes: list[ClassInfo] = field(default_factory=list)
    models: dict[str, ModelDef] = field(default_factory=dict)
    forms: list[FormDef] = field(default_factory=list)
    admins: dict[str, AdminDef] = field(default_factory=dict)
    registrations: list[tuple[str, str | None, Loc]] = field(default_factory=list)
    apps: dict[str, Loc] = field(default_factory=dict)
    middleware: dict[str, Loc] = field(default_factory=dict)
    cache_page: list[Loc] = field(default_factory=list)
    attr_assignments: list[tuple[str, Loc, bool]] = field(default_factory=list)  # (attribute, where, from request)
    ranges: list[tuple[Loc, str]] = field(default_factory=list)
    dynamic_names: list[tuple[Loc, str]] = field(default_factory=list)
    bilateral: list[tuple[str, Loc]] = field(default_factory=list)  # custom transforms with bilateral = True
    bilateral_in: list[tuple[Loc, str]] = field(default_factory=list)  # e.g. name__unaccent__in=...
    truncator_html: list[Loc] = field(default_factory=list)
    ogr: list[Loc] = field(default_factory=list)
    templates_attr: list[tuple[Loc, str]] = field(default_factory=list)
    templates_any: list[Loc] = field(default_factory=list)
    gis_imports: list[Loc] = field(default_factory=list)


def _name(node) -> str | None:
    """Last name in a dotted reference: models.RasterField -> RasterField."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    if isinstance(node, ast.Subscript):
        return _name(node.value)
    return None


def _strings(node) -> object:
    """A list/tuple of strings (nested tuples flattened), "__all__", or "dynamic"."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return "__all__" if node.value == "__all__" else [node.value]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out = []
        for elt in node.elts:
            sub = _strings(elt)
            if isinstance(sub, list):
                out.extend(sub)
            elif sub == "__all__":
                return "__all__"
            else:
                return "dynamic"
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _strings(node.left), _strings(node.right)
        if isinstance(a, list) and isinstance(b, list):
            return a + b
    return "dynamic"


def _fieldset_fields(node) -> object:
    """Field names inside fieldsets = ((name, {"fields": (...)}), ...)."""
    if not isinstance(node, (ast.List, ast.Tuple)):
        return "dynamic"
    out = []
    for item in node.elts:
        if not isinstance(item, (ast.List, ast.Tuple)) or len(item.elts) != 2 or not isinstance(item.elts[1], ast.Dict):
            return "dynamic"
        d = item.elts[1]
        for k, v in zip(d.keys, d.values):
            if isinstance(k, ast.Constant) and k.value == "fields":
                sub = _strings(v)
                if not isinstance(sub, list):
                    return "dynamic"
                out.extend(sub)
    return out


def _class_assigns(cls: ast.ClassDef) -> dict:
    out = {}
    for stmt in cls.body:
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    out[t.id] = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            out[stmt.target.id] = stmt.value
    return out


def _meta(cls: ast.ClassDef) -> dict:
    for stmt in cls.body:
        if isinstance(stmt, ast.ClassDef) and stmt.name == "Meta":
            return _class_assigns(stmt)
    return {}


def _methods(cls: ast.ClassDef) -> dict:
    return {s.name: s for s in cls.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))}


def _returns_false(fn) -> bool:
    body = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
    return (len(body) == 1 and isinstance(body[0], ast.Return) and isinstance(body[0].value, ast.Constant)
            and body[0].value.value is False)


def _kw(call: ast.Call, name: str):
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _const(node, default=None):
    return node.value if isinstance(node, ast.Constant) else default


def _uses_request(node) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in ("request", "data", "validated_data", "payload", "body"):
            return True
        if isinstance(sub, ast.Attribute) and sub.attr in ("POST", "GET", "data", "body", "FILES", "query_params"):
            return True
    return False


def _range_value_ok(node) -> tuple[bool, str]:
    if isinstance(node, (ast.List, ast.Tuple)):
        if any(isinstance(e, ast.Starred) for e in node.elts):
            return False, "a list built with * (its length isn't fixed)"
        if len(node.elts) == 2:
            return True, ""
        return False, f"a literal with {len(node.elts)} values"
    return False, "a value computed at run time: check that it always has exactly two items"


# Lookups through a bilateral transform ending in __in. Django ships one bilateral transform itself:
# django.contrib.postgres's Unaccent (the __unaccent lookup). Custom ones are found by their class (bilateral = True).
BILATERAL_BUILTINS = ("unaccent",)


def _bilateral_in(lookup: str) -> bool:
    parts = lookup.split("__")
    return len(parts) >= 3 and parts[-1] == "in" and any(p in BILATERAL_BUILTINS for p in parts[1:-1])


def _unparse(node, limit=48) -> str:
    try:
        text = ast.unparse(node)
    except Exception:  # pragma: no cover - ast.unparse handles every node the parser makes
        text = type(node).__name__
    return text if len(text) <= limit else text[: limit - 3] + "..."


class _Visitor(ast.NodeVisitor):
    def __init__(self, proj: Project, rel: str, migrations: bool):
        self.p = proj
        self.rel = rel
        self.migrations = migrations
        self.raster_names = {"RasterField"}
        self.file_gis = False  # this file imports from django.contrib.gis
        self.decorator_calls: set[int] = set()  # @admin.register(...) calls, already recorded with their class

    def loc(self, node) -> Loc:
        return Loc(self.rel, getattr(node, "lineno", 0))

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        if mod.startswith("django.contrib.gis"):
            self.p.gis_imports.append(self.loc(node))
            self.file_gis = True
        for a in node.names:
            if a.name == "RasterField" and a.asname:
                self.raster_names.add(a.asname)
        self.generic_visit(node)

    def visit_Import(self, node):
        for a in node.names:
            if a.name.startswith("django.contrib.gis"):
                self.p.gis_imports.append(self.loc(node))
                self.file_gis = True
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef):
        self.decorator_calls.update(id(d) for d in node.decorator_list if isinstance(d, ast.Call))
        assigns = _class_assigns(node)
        if _const(assigns.get("bilateral")) is True:
            self.p.bilateral.append((node.name, self.loc(node)))
        if node.name != "Meta":
            info = ClassInfo(node.name, self.loc(node), [b for b in (_name(x) for x in node.bases) if b], assigns,
                             _meta(node), _methods(node), list(node.decorator_list), in_migrations=self.migrations)
            for stmt in node.body:
                targets, value = [], None
                if isinstance(stmt, ast.Assign):
                    targets, value = [t for t in stmt.targets if isinstance(t, ast.Name)], stmt.value
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    targets, value = [stmt.target], stmt.value
                if not isinstance(value, ast.Call):
                    continue
                callee = _name(value.func)
                for t in targets:
                    if callee in self.raster_names:
                        ed = _const(_kw(value, "editable"))
                        info.raster.append(RasterFieldDef(node.name, t.id, ed if isinstance(ed, bool) else None,
                                                          self.loc(stmt)))
                    elif callee == "OneToOneField" and _const(_kw(value, "primary_key")) is True:
                        info.o2o_pk.append((t.id, self.loc(stmt)))
            self.p.classes.append(info)
            if not self.migrations:
                for d in node.decorator_list:
                    if _name(d) == "register" and isinstance(d, ast.Call):
                        for arg in d.args:
                            m = _name(arg)
                            if m:
                                self.p.registrations.append((m, node.name, self.loc(d)))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        callee = _name(node.func)
        if self.migrations:
            self.generic_visit(node)
            return
        if callee == "register" and isinstance(node.func, ast.Attribute) and node.args \
                and id(node) not in self.decorator_calls:
            owner_name = _name(node.func.value) or ""
            if owner_name in ("site", "admin") or owner_name.endswith("site"):
                first = node.args[0]
                admin_cls = _name(node.args[1]) if len(node.args) > 1 else None
                if admin_cls is None and _kw(node, "admin_class") is not None:
                    admin_cls = _name(_kw(node, "admin_class"))
                for t in (first.elts if isinstance(first, (ast.List, ast.Tuple)) else [first]):
                    m = _name(t)
                    if m:
                        self.p.registrations.append((m, admin_cls, self.loc(node)))
        if callee in ("modelform_factory", "modelformset_factory", "inlineformset_factory") and node.args:
            target = node.args[1] if callee == "inlineformset_factory" and len(node.args) > 1 else node.args[0]
            fields = _strings(_kw(node, "fields")) if _kw(node, "fields") is not None else None
            exclude = _strings(_kw(node, "exclude")) if _kw(node, "exclude") is not None else []
            self.p.forms.append(FormDef("factory", callee, self.loc(node), _name(target), fields,
                                        exclude if isinstance(exclude, list) else []))
        if callee in ("cache_page", "CacheMiddleware"):
            self.p.cache_page.append(self.loc(node))
        if callee == "chars" and isinstance(node.func, ast.Attribute) and _const(_kw(node, "html")) is True:
            self.p.truncator_html.append(self.loc(node))

        for k in node.keywords:
            if k.arg and _bilateral_in(k.arg):
                self.p.bilateral_in.append((self.loc(k.value), k.arg))
            if k.arg and k.arg.endswith("__range"):
                ok, why = _range_value_ok(k.value)
                if not ok:
                    self.p.ranges.append((self.loc(k.value), f"{k.arg}= {why}"))
            elif k.arg is None:
                if isinstance(k.value, ast.Dict):
                    for key, val in zip(k.value.keys, k.value.values):
                        if isinstance(key, ast.Constant) and isinstance(key.value, str):
                            if _bilateral_in(key.value):
                                self.p.bilateral_in.append((self.loc(val), key.value))
                            if key.value.endswith("__range"):
                                ok, why = _range_value_ok(val)
                                if not ok:
                                    self.p.ranges.append((self.loc(val), f"{key.value}= {why}"))
                        elif key is not None:
                            text = _unparse(key)
                            if "__range" in text:
                                self.p.ranges.append((self.loc(key), f"{text}= (lookup name built at run time)"))
                            if callee in QUERY_NAME_METHODS or callee in ("filter", "exclude", "get", "Q"):
                                self.p.dynamic_names.append((self.loc(key), f"{callee}(**{{{text}: ...}})"))
                elif callee in QUERY_NAME_METHODS and isinstance(node.func, ast.Attribute):
                    self.p.dynamic_names.append((self.loc(node), f"{callee}(**{_unparse(k.value, 30)})"))
        if callee in QUERY_NAME_METHODS and isinstance(node.func, ast.Attribute):
            for arg in node.args:
                starred = isinstance(arg, ast.Starred)
                if callee in ("annotate", "aggregate", "alias") and not starred:
                    continue  # positional expressions get an alias Django builds itself
                if starred or isinstance(arg, (ast.Name, ast.Subscript, ast.JoinedStr, ast.BinOp, ast.Attribute,
                                               ast.Call)) and not (isinstance(arg, ast.Call) and
                                                                   _name(arg.func) in ("F", "Lower", "Upper", "Cast")):
                    self.p.dynamic_names.append((self.loc(arg), f"{callee}({_unparse(arg, 40)})"))
        self.generic_visit(node)

    def visit_Name(self, node):
        if node.id in OGR_NAMES and self.file_gis and not self.migrations and isinstance(node.ctx, ast.Load):
            self.p.ogr.append(self.loc(node))

    def visit_Attribute(self, node):
        if node.attr in OGR_NAMES and self.file_gis and not self.migrations:
            self.p.ogr.append(self.loc(node))
        self.generic_visit(node)

    def _collect_setting(self, target_name: str, value, node):
        if value is None:
            return
        strings = _strings(value)
        if not isinstance(strings, list):
            strings = [n.value for n in ast.walk(value) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        upper = target_name.upper()
        if upper.endswith("APPS"):
            for s in strings:
                self.p.apps.setdefault(s, self.loc(node))
        if upper.endswith("MIDDLEWARE") or upper.endswith("MIDDLEWARE_CLASSES"):
            for s in strings:
                self.p.middleware.setdefault(s, self.loc(node))

    def visit_Assign(self, node):
        if not self.migrations:
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self._collect_setting(t.id, node.value, node)
                elif isinstance(t, ast.Attribute):
                    self.p.attr_assignments.append((t.attr, self.loc(node), _uses_request(node.value)))
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        if isinstance(node.target, ast.Name) and not self.migrations:
            self._collect_setting(node.target.id, node.value, node)
        self.generic_visit(node)

    def visit_Expr(self, node):
        c = node.value
        if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr in ("append", "insert",
                                                                                            "extend") \
                and not self.migrations:
            owner = _name(c.func.value) or ""
            for arg in c.args:
                self._collect_setting(owner, arg, node)
        self.generic_visit(node)


def _walk_files(root: str, suffixes: tuple):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS
                             and not os.path.exists(os.path.join(dirpath, d, "pyvenv.cfg"))
                             and d not in ("site-packages", "dist-packages"))
        for name in sorted(filenames):
            if name.lower().endswith(suffixes):
                yield os.path.join(dirpath, name)


TEMPLATE_EXT = (".html", ".htm", ".txt", ".xml", ".svg", ".jinja", ".jinja2", ".j2", ".djhtml", ".dtl", ".email")
_TRUNC = re.compile(r"\{\{[^}]*\|\s*truncatechars_html\b[^}]*\}\}")


def scan_templates(root: str, proj: Project):
    for path in _walk_files(root, TEMPLATE_EXT):
        try:
            if os.path.getsize(path) > 1_000_000:
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        if "truncatechars_html" not in text:
            continue
        rel = os.path.relpath(path, root)
        for m in _TRUNC.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            proj.templates_any.append(Loc(rel, line))
            # Inside a tag (so inside an attribute value) when the last "<" before it comes after the last ">".
            lt, gt = text.rfind("<", 0, m.start()), text.rfind(">", 0, m.start())
            if lt > gt:
                tag = re.match(r"<\s*([A-Za-z][\w-]*)", text[lt:lt + 40])
                proj.templates_attr.append((Loc(rel, line), tag.group(1) if tag else "?"))


def _looks_like_model_base(base: str) -> bool:
    return base == "Model" or (base.endswith("Model") and not base.endswith(NOT_MODEL_SUFFIXES)
                               and base not in ("ModelAdmin", "GISModelAdmin"))


def _classify(proj: Project):
    by_name: dict[str, list[ClassInfo]] = {}
    for c in proj.classes:
        if not c.in_migrations:
            by_name.setdefault(c.name, []).append(c)

    # Models: classes that look like Django models, plus everything that inherits from one of them.
    model_names = {c.name for c in proj.classes if not c.in_migrations and (
        c.raster or c.o2o_pk or any(_looks_like_model_base(b) for b in c.bases))}
    model_names -= {c.name for c in proj.classes if c.name.endswith(NOT_MODEL_SUFFIXES) and not (c.raster or c.o2o_pk)}
    for _ in range(10):
        more = {c.name for c in proj.classes if not c.in_migrations and c.name not in model_names
                and any(b in model_names for b in c.bases) and not c.name.endswith(NOT_MODEL_SUFFIXES)}
        if not more:
            break
        model_names |= more
    for name in sorted(model_names):
        # A model can be defined more than once (if/else on a Django version, or two apps with the same class
        # name). Keep every raster field any definition declares: one of them is the class that runs.
        defs = by_name[name]
        c = defs[0]
        raster, o2o = [], []
        for d in defs:
            raster += [r for r in d.raster if r.name not in {x.name for x in raster}]
            o2o += [o for o in d.o2o_pk if o[0] not in {x[0] for x in o2o}]
        proj.models[name] = ModelDef(name, c.loc, c.bases, _const(c.meta.get("abstract")) is True,
                                     _const(c.meta.get("proxy")) is True, raster, o2o)
    for _ in range(10):  # inherited raster fields (abstract parents and multi-table inheritance)
        changed = False
        for m in proj.models.values():
            for b in m.bases:
                parent = proj.models.get(b)
                if parent and parent is not m:
                    for r in parent.raster:
                        if not any(x.name == r.name for x in m.raster):
                            m.raster.append(RasterFieldDef(m.name, r.name, r.editable, r.loc))
                            changed = True
        if not changed:
            break

    # Forms, serializers and edit views, with Meta inherited from a project parent class when not overridden.
    kinds: dict[str, str] = {}
    for c in proj.classes:
        if c.in_migrations:
            continue
        if any(b.endswith(FORM_BASE_SUFFIXES) for b in c.bases):
            kinds[c.name] = "modelform"
        elif any(b.endswith(SERIALIZER_BASE_SUFFIXES) for b in c.bases):
            kinds[c.name] = "serializer"
        elif any(b.endswith(EDIT_VIEW_BASES) for b in c.bases):
            kinds[c.name] = "view"
    for _ in range(10):
        more = {c.name: kinds[b] for c in proj.classes if not c.in_migrations and c.name not in kinds
                for b in c.bases if b in kinds}
        if not more:
            break
        kinds.update(more)

    def inherited(c: ClassInfo, attr: str, where: str, depth: int = 0):
        src = c.meta if where == "meta" else c.assigns
        if attr in src:
            return src[attr]
        if depth > 8:
            return None
        for b in c.bases:
            for parent in by_name.get(b, []):
                if parent is not c:
                    v = inherited(parent, attr, where, depth + 1)
                    if v is not None:
                        return v
        return None

    for c in proj.classes:
        kind = kinds.get(c.name)
        if c.in_migrations or not kind:
            continue
        where = "assigns" if kind == "view" else "meta"
        model_node = inherited(c, "model", where)
        model = _name(model_node) if model_node is not None else None
        if kind == "view" and model is None:
            q = inherited(c, "queryset", "assigns")
            if q is not None:
                for sub in ast.walk(q):
                    if isinstance(sub, ast.Attribute) and sub.attr == "objects":
                        model = _name(sub.value)
                        break
        fnode = inherited(c, "fields", where)
        fields = _strings(fnode) if fnode is not None else None
        enode = inherited(c, "exclude", where)
        exclude = _strings(enode) if enode is not None else []
        ro_node = inherited(c, "read_only_fields", "meta")
        ro = _strings(ro_node) if ro_node is not None else []
        ro = list(ro) if isinstance(ro, list) else []
        ek = inherited(c, "extra_kwargs", "meta")
        if isinstance(ek, ast.Dict):
            for k, v in zip(ek.keys, ek.values):
                if isinstance(k, ast.Constant) and isinstance(v, ast.Dict):
                    for kk, vv in zip(v.keys, v.values):
                        if _const(kk) == "read_only" and _const(vv) is True:
                            ro.append(k.value)
        if kind == "serializer":
            for name, value in c.assigns.items():
                if isinstance(value, ast.Call) and _const(_kw(value, "read_only")) is True:
                    ro.append(name)
        form_class = None
        if kind == "view":
            fc = inherited(c, "form_class", "assigns") or inherited(c, "serializer_class", "assigns")
            form_class = _name(fc) if fc is not None else None
        login = any(b in LOGIN_MIXINS for b in c.bases) or any(_name(d) in ("login_required", "permission_required",
                                                                           "staff_member_required", "user_passes_test",
                                                                           "method_decorator") for d in c.decorators)
        if kind == "view" and model is None and form_class is None:
            continue
        proj.forms.append(FormDef(kind, c.name, c.loc, model, fields, exclude if isinstance(exclude, list) else [],
                                  ro, form_class, login, c.bases))

    # Admin classes (and inlines), with attributes inherited from project parents.
    admin_names = {c.name for c in proj.classes if not c.in_migrations and (
        any(b.endswith(ADMIN_BASE_SUFFIXES) or b.endswith(INLINE_BASE_SUFFIXES) for b in c.bases)
        or any(_name(d) == "register" for d in c.decorators))}
    for _ in range(10):
        more = {c.name for c in proj.classes if not c.in_migrations and c.name not in admin_names
                and any(b in admin_names for b in c.bases)}
        if not more:
            break
        admin_names |= more
    inline_names = {c.name for c in proj.classes if any(b.endswith(INLINE_BASE_SUFFIXES) for b in c.bases)}
    for _ in range(10):
        more = {c.name for c in proj.classes if c.name not in inline_names and any(b in inline_names for b in c.bases)}
        if not more:
            break
        inline_names |= more
    for c in proj.classes:
        if c.in_migrations or c.name not in admin_names:
            continue
        a = AdminDef(c.name, c.loc, inline=c.name in inline_names)
        if a.inline:
            m = inherited(c, "model", "assigns")
            a.model = _name(m) if m is not None else None
        f = inherited(c, "fields", "assigns")
        a.fields = _strings(f) if f is not None else None
        fs = inherited(c, "fieldsets", "assigns")
        a.fieldsets = _fieldset_fields(fs) if fs is not None else None
        ex = inherited(c, "exclude", "assigns")
        ex = _strings(ex) if ex is not None else []
        a.exclude = ex if isinstance(ex, list) else []
        ro = inherited(c, "readonly_fields", "assigns")
        a.readonly = _strings(ro) if ro is not None else None
        fm = inherited(c, "form", "assigns")
        a.form = _name(fm) if fm is not None else None
        il = inherited(c, "inlines", "assigns")
        if isinstance(il, (ast.List, ast.Tuple)):
            a.inlines = [n for n in (_name(e) for e in il.elts) if n]
        methods = {}
        stack, seen = [c], set()
        while stack:
            cur = stack.pop()
            if id(cur) in seen:
                continue
            seen.add(id(cur))
            for k, v in cur.methods.items():
                methods.setdefault(k, v)
            for b in cur.bases:
                stack.extend(p for p in by_name.get(b, []) if id(p) not in seen)
        a.dynamic = sorted(m for m in methods if m in ("get_fields", "get_fieldsets", "get_form", "get_exclude",
                                                       "get_readonly_fields", "get_formsets_with_inlines"))
        a.no_write = all(m in methods and _returns_false(methods[m]) for m in ("has_add_permission",
                                                                             "has_change_permission"))
        proj.admins.setdefault(c.name, a)


def scan(root: str) -> Project:
    root = os.path.abspath(root)
    proj = Project(root)
    for path in _walk_files(root, (".py",)):
        rel = os.path.relpath(path, root)
        try:
            if os.path.getsize(path) > 2_000_000:
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            tree = ast.parse(src, filename=rel)
        except (SyntaxError, ValueError, OSError):
            proj.unparsed.append(rel)
            continue
        proj.files += 1
        migrations = "/migrations/" in "/" + rel.replace(os.sep, "/")
        _Visitor(proj, rel, migrations).visit(tree)
    scan_templates(root, proj)
    _classify(proj)
    return proj


def is_mti_child(proj: Project, model: ModelDef) -> bool:
    if model.proxy:
        return False
    return any(proj.models.get(b) is not None and not proj.models[b].abstract for b in model.bases)
