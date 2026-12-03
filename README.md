# django4shell-check: is your Django project exposed to Django4Shell and the six other December 2026 flaws?

On 2 December 2026 Django released 6.1.4, 6.0.11 and 5.2.20, fixing seven security flaws. The one in the headlines,
"Django4Shell" (CVE-2026-124827), lets anyone who can submit a value for a GeoDjango `RasterField` make the server
write a file to a path they choose, which can lead to code execution. The one with the highest score, a SQL injection
(CVE-2026-132092, CVSS 9.8), needs a query shape few apps have.

Whether either matters depends on your code, not only on your Django version. `d4scheck` answers that by reading the
project:

1. **`scan`**: which Django version the project asks for or has installed, and for each of the seven CVEs whether the
   feature it needs is in your code, with the file and line.
2. **`traces`**: files an attack on the RasterField flaw could leave behind on a server.
3. **`versions`**: the fixed releases, support dates and the seven CVEs with Django's own severity and CVSS scores.
4. **`census`**: the GitHub code-search count behind the companion article (counts only).

It reads files only. It never imports, runs or installs your project, its settings or its packages. That matters
here: starting a Python interpreter in an attacked virtualenv would run whatever start-up file was planted there.

This is the companion code to the TrickyWorld article "Django4Shell and 6 More Django Flaws: Check Now".

## Install

Python 3.10 or newer. Standard library only, nothing to install.

```bash
git clone https://github.com/vishal1610kamal/trickyworld_django4shell_check.git
cd trickyworld_django4shell_check
python3 -m d4scheck --help
```

## Scan a project (`scan`)

```bash
python3 -m d4scheck scan /path/to/your/project
python3 -m d4scheck scan /path/to/your/project --venv /path/to/venv   # read the installed version too
python3 -m d4scheck scan /path/to/your/project --json                 # everything, for CI
```

The Django version comes from, in order of trust: installed package metadata (in a virtualenv inside the project, or
one given with `--venv`), lock files (`poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`), then pins in
`requirements*.txt`, `requirements/*.txt`, `pyproject.toml`, `Pipfile`, `setup.cfg`, `setup.py`, conda environment
files and `pip install` lines in Dockerfiles. A range such as `Django>=4.2,<5.0` is reported as one that can never
install a fixed release. Django installed by a Linux distribution (`dist-packages`) gets a note: distributions add
their own patches without changing the version number, so check their security tracker.

Part of the output for a test project on Django 4.2 (from `tests/fixtures/geo_affected`):

```text
Django: NOT FIXED: requirements.txt:2 ==4.2.11: 4.2 is unsupported (support ended 7 April 2026; last release 4.2.30): Django will not fix it, upgrade to 5.2.20 or later
GeoDjango: enabled (config/settings.py:1)

[AFFECTED] CVE-2026-124827 Django4Shell: Server-side file write via RasterField assignment (Django severity high)
    5 form route(s) accept raster input on an unfixed Django
      maps/models.py:7  Elevation.rast  (editable not set)
          EXPOSED admin      Elevation (default ModelAdmin)  maps/admin.py:6  registered without a ModelAdmin: default admin form (every editable field)  [who: staff users with add or change permission on Elevation]
          EXPOSED modelform  ElevationForm  maps/forms.py:6  fields = "__all__"  [who: anyone who can reach the views that use it]
          EXPOSED view       UploadElevation  maps/views.py:9  listed in fields  [who: anyone who can reach this view: no login check found on the class]
          REVIEW  assignment .rast = ...  maps/views.py:29  assigns request data straight to the field: validate it; ...
[REVIEW] CVE-2026-132092: SQL injection in range and in lookups (Django severity high)
    both conditions appear: names chosen at run time, and a range or bilateral lookup that could get an unexpected number of values
      maps/views.py:23  __range: id__range= a value computed at run time: check that it always has exactly two items
      maps/views.py:23  field or alias names chosen at run time: values(*cols)
```

Exit code: 0 nothing to fix, 1 review or upgrade, 2 at least one flaw affects the project.

### What it looks for

| CVE | Django severity / CVSS 3.1 | What the scan checks |
| --- | --- | --- |
| CVE-2026-124827 (Django4Shell) | high / 8.8 | Every `RasterField` (also through `import ... as`, and inherited from abstract or concrete parents), then every route that turns request data into it: admin registrations (default admin, `fields`, `fieldsets`, `exclude`, `readonly_fields`, custom `form`, `get_fields()` and friends, add/change permissions that return `False`), inlines, `ModelForm`s (also inherited `Meta`), `modelform_factory()`, generic `CreateView`/`UpdateView` (with or without a login mixin), Django REST framework serializers and viewsets (`read_only_fields`, `extra_kwargs`, declared read-only fields), and direct assignments of request data to the field |
| CVE-2026-132092 (SQL injection) | high / 9.8 | Field or alias names chosen at run time in `values()`, `values_list()`, `annotate(**)`, `alias(**)`, `aggregate(**)`, `order_by()` and `filter(**{...})`; `__range` values that are not a literal pair; `__in` through a bilateral transform (`__unaccent__in`, or a custom class with `bilateral = True`) |
| CVE-2026-115868 (XSS) | moderate / 6.1 | `truncatechars_html` inside an HTML attribute in templates, and `Truncator(...).chars(..., html=True)` |
| CVE-2026-125673 (cache poisoning) | low / 3.7 | `UpdateCacheMiddleware`, `FetchFromCacheMiddleware`, `CacheMiddleware` and `cache_page()`; reminds you to clear the cache after upgrading |
| CVE-2026-119642 (admin, pk alias) | low / 2.7 | Admin-registered models with a `OneToOneField(primary_key=True)` or multi-table inheritance |
| CVE-2026-127929 (admin, reverse relations) | low / 2.7 | Admin registrations; Django 4.2 is reported as probably not affected (the flaw came back in 5.0.3) |
| CVE-2026-132809 (heap overflow) | low / 5.3 | `OGRGeometry`, `DataSource` and `LayerMapping` in files that import from `django.contrib.gis` |

Limits: the scan reads code, so forms built at run time, fields added by third-party packages and admin classes from
other packages show up as REVIEW, not as answers. A REVIEW line is a place to look, not a finding.

## Look for traces of an attack (`traces`)

```bash
python3 -m d4scheck traces /path/to/project /path/to/venv --since 2026-10-01
```

It lists, without opening any code:

- `sitecustomize.py` and `usercustomize.py` that no installed package owns (Python runs them at start-up);
- `.pth` files in `site-packages` that no package's `RECORD` lists (Python runs their `import` lines at start-up);
- `.hdr` and `.prj` files next to code. GDAL's EHdr driver, the one named in the research, writes a `.hdr` header
  next to every file it creates (`CPLResetExtensionSafe(pszFilename, "hdr")` in `frmts/raw/ehdrdataset.cpp`) and a
  `.prj` file when the raster has a spatial reference, which Django's dict input requires. A planted
  `sitecustomize.py` would sit next to `sitecustomize.hdr` and `sitecustomize.prj`;
- code files (`.py`, `.pth`, `.sh`, `.php`...) inside `media`, `uploads` and `static` folders;
- with `--since`, Python files changed after a date.

A clean result is not proof: other GDAL drivers leave other files, and an attacker can delete them. If something
turns up, treat the server as compromised, rotate the secrets the app could read and rebuild from a clean image.

## The fixed releases (`versions`)

```bash
python3 -m d4scheck versions          # table
python3 -m d4scheck versions 4.2.11   # one version: exit 1 when it lacks the fixes
```

| Series | Fixed in | Supported until |
| --- | --- | --- |
| 5.2 LTS | 5.2.20 | April 2028 |
| 6.0 | 6.0.11 | April 2027 |
| 6.1 | 6.1.4 | December 2027 |
| 5.1, 5.0, 4.2 and older | no fix | ended (4.2 on 7 April 2026; last release 4.2.30) |

Django did not evaluate 4.2 for these flaws. `results/django-4.2.30-code-check.md` compares the code each fix changed
in 5.2.19 with 4.2.30: four of the seven fixes touch code that is unchanged there, both "high" flaws included, and
4.2.30 also lacks the August and October 2026 raster fixes.

## The GitHub count (`census`)

```bash
python3 -m d4scheck census search --gh                     # or set GITHUB_TOKEN instead of --gh
python3 -m d4scheck census exposure --gh --repos-file FILE  # FILE: owner/name lines, e.g. from --repos-out
```

`search` runs three code searches (`RasterField filename:models.py`, `"models.RasterField"`, `"fields.RasterField"`,
all `language:Python`), drops files inside bundled copies of Django (`django/contrib/gis/`, `gis_tests/`,
`site-packages/`, committed virtualenvs) and counts the repositories left. `exposure` reads only the dependency files
and the models, admin, forms, serializers, views and settings files of each repository through GitHub's API, scans
them in a temporary folder and deletes it. Both print counts only, never repository names, so the output can't be
used as a list of targets. Results from 3 December 2026 are in `results/`: 67 public repositories with a
RasterField in their own code; 30 still define one in current model code; 8 of those let a form or API accept it
(7 through the default admin form); none pins a fixed release yet, and 15 are tied to a Django series that will
never get one. Add `--cache DIR` to keep the downloads in a private folder and re-run without fetching again.

## Tests

```bash
python3 -m unittest                  # offline: fixtures and fakes
D4S_LIVE=1 python3 -m unittest       # also checks the built-in facts against djangoproject.com, CVE.org and PyPI
```

The live tests compare the tool's CVE list, severities and CVSS scores with the CVE records, the fixed releases and the
last 4.2 release with PyPI, and the support table with Django's download page.

## Sources

- Django security releases issued: 6.1.4, 6.0.11, and 5.2.20:
  https://www.djangoproject.com/weblog/2026/dec/02/security-releases/
- The CVE records: https://www.cve.org/CVERecord?id=CVE-2026-124827 (and the six others)
- Django's security archive: https://docs.djangoproject.com/en/dev/releases/security/
- Supported versions: https://www.djangoproject.com/download/
- Raster security considerations: https://docs.djangoproject.com/en/dev/ref/contrib/gis/gdal/#raster-security

## License

MIT
