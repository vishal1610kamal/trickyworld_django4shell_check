# Does Django 4.2.30 carry the code the 2 December 2026 fixes changed?

Django's CVE records for the seven flaws say "Earlier, unsupported Django series (such as 5.1.x, 5.0.x, and 4.2.x)
were not evaluated and may also be affected." Django 4.2's extended support ended on 7 April 2026 and 4.2.30 was its
last release, so it gets no fix.

This file compares, for each fix, the code the 5.2-branch commit changed (as it was in 5.2.19, the last unfixed 5.2
release) with the same code in 4.2.30. It is a reading of the source, checked on 3 December 2026. Nothing was run
against a live site, and "same code" does not prove a flaw can be exploited the same way on 4.2.

Sources: the tagged files at `https://raw.githubusercontent.com/django/django/<tag>/<path>` for the tags `4.2.30`,
`5.2.19` and `5.2.20`, and the four commits per CVE linked from each CVE record (the 5.2 ones are listed below).

| CVE | 5.2 fix commit | What the fix changed | In 4.2.30 |
| --- | --- | --- | --- |
| CVE-2026-124827 (Django4Shell) | 02d09443c441 | `RasterField` gets `editable=False` by default and an `init_raster` hook that rejects non-`MEM` drivers in dict/JSON input; `contribute_to_class` passes that hook to `SpatialProxy` | Same code as 5.2.19: `django/contrib/gis/db/models/fields.py` line 420 is `SpatialProxy(gdal.GDALRaster, self)` (5.2.19: line 455), no driver check, no `editable` default |
| (same) | | The August and October fixes (CVE-2026-15307, CVE-2026-87890) added `DisallowedRasterLookup` to `django/contrib/gis/gdal/raster/source.py` | Absent: 0 occurrences in 4.2.30, 3 in 5.2.19 |
| CVE-2026-132092 (SQL injection) | 5a8963c9fcb4 | `Range.get_rhs_op` unpacks exactly two values; `batch_process_rhs` zips with `strict=True` | Same code: `django/db/models/lookups.py` line 558 `"BETWEEN %s AND %s" % (rhs[0], rhs[1])` and line 305 `zip(*pre_processed)`; `FORBIDDEN_ALIAS_PATTERN` (query.py line 51) allows `%`, as in 5.2.19 |
| CVE-2026-115868 (XSS) | 781dd5f5d53b | `TruncateCharsHTMLParser.process()` escapes text that fits exactly | Not present: 4.2.30's `django/utils/text.py` has no `TruncateCharsHTMLParser` (it truncates HTML with older code). Nobody has checked that older code for a similar bug |
| CVE-2026-125673 (cache poisoning) | 7e797bf00d14 | `HttpRequest.build_absolute_uri()` with no location now returns scheme, host and full path as they are; before, a path containing `/./` or `/../` went through `urljoin()`, which resolved those segments, so the cache key matched another URL | Same code: `django/http/request.py` line 214 `location = "//%s" % self.get_full_path()` (5.2.19: line 268) |
| CVE-2026-119642 (admin, pk alias) | 8171bbca0a7a | `ModelAdmin.lookup_allowed()` maps `pk` to the real primary key name | Same check: 4.2.30's `lookup_allowed()` (options.py line 433) has no `pk` handling, so `pk` falls through as an unknown field |
| CVE-2026-127929 (admin, reverse relations) | b171e45ad9e3 | `lookup_allowed()` rejects reverse relations again | Probably not affected: the regression came with commit 8db593de05c3 in 5.0.3, which added `and (field.is_relation or not field.primary_key)` (5.2.19 options.py line 488); 4.2.30 has the older check |
| CVE-2026-132809 (heap overflow) | 51dcaaf51d1c | `get_wkbsize` for `OGR_G_WkbSizeEx` returns `size_t` instead of `int` | Not present: 4.2.30 uses `OGR_G_WkbSize` only (`django/contrib/gis/gdal/prototypes/geom.py` line 91). Not checked for other large-geometry bugs |

Result: four of the seven fixes touch code that is unchanged in 4.2.30, including both flaws Django rates "high".
A GeoDjango app on 4.2.30 also lacks the August and October raster fixes.
