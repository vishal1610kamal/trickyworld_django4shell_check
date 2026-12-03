import os
import unittest

from d4scheck import astscan, deps, report

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")


def run(name):
    root = os.path.join(FIX, name)
    found = deps.scan(root)
    vi = report.version_info(found, *deps.summary(found))
    proj = astscan.scan(root)
    vs = report.verdicts(proj, vi)
    return proj, vi, {v.cve.id: v for v in vs}, report.exit_code(vs, vi)


class Affected(unittest.TestCase):
    def setUp(self):
        self.proj, self.vi, self.v, self.code = run("geo_affected")

    def test_version(self):
        self.assertEqual(self.vi.state, "unfixed")
        self.assertEqual(self.vi.series, (4, 2))

    def test_django4shell_routes(self):
        routes = report.raster_routes(self.proj)
        statuses = {(m, f): sorted((rt.kind, rt.status) for rt in rts) for (m, f), (_, rts) in routes.items()}
        self.assertEqual(statuses[("Elevation", "rast")],
                         [("admin", "exposed"), ("assignment", "review"), ("modelform", "exposed"),
                          ("view", "exposed")])
        self.assertEqual(statuses[("Landcover", "grid")], [("admin", "exposed"), ("serializer", "exposed")])
        self.assertEqual(statuses[("SatelliteTile", "tile")], [("admin", "hidden")])
        self.assertEqual(self.v["CVE-2026-124827"].status, report.AFFECTED)

    def test_view_without_login_is_called_out(self):
        routes = report.raster_routes(self.proj)
        view = [rt for rt in routes[("Elevation", "rast")][1] if rt.kind == "view"][0]
        self.assertIn("no login check", view.who)

    def test_other_cves(self):
        self.assertEqual(self.v["CVE-2026-132092"].status, report.REVIEW)
        self.assertEqual(self.v["CVE-2026-115868"].status, report.APPLIES)
        self.assertEqual(self.v["CVE-2026-125673"].status, report.APPLIES)
        self.assertTrue(any("clear the cache" in t for t in self.v["CVE-2026-125673"].todo))
        self.assertEqual(self.v["CVE-2026-119642"].status, report.APPLIES)
        self.assertEqual(len(self.v["CVE-2026-119642"].evidence), 2)
        self.assertEqual(self.v["CVE-2026-127929"].status, report.NOT_FOUND)  # 4.2: regression came in 5.0.3
        self.assertIn("5.0.3", self.v["CVE-2026-127929"].summary)
        self.assertEqual(self.v["CVE-2026-132809"].status, report.APPLIES)
        self.assertEqual(self.code, 2)

    def test_4_2_code_notes(self):
        ev = " ".join(self.v["CVE-2026-124827"].evidence)
        self.assertIn("Django 4.2.30: same assignment code", ev)


class AdminVariants(unittest.TestCase):
    def test_each_admin_shape(self):
        proj, vi, v, code = run("admin_variants")
        routes = report.raster_routes(proj)

        def st(model):
            return sorted((rt.kind, rt.status) for rt in routes[(model, "rast")][1])

        self.assertEqual(st("A"), [("admin", "hidden")])  # fields without the raster
        self.assertEqual(st("B"), [("admin", "exposed")])  # fieldsets with it
        self.assertEqual(st("C"), [("admin", "hidden")])  # exclude
        self.assertEqual(st("D"), [("admin", "review")])  # get_fields()
        self.assertEqual(st("E"), [("admin", "hidden"), ("modelform", "exposed"), ("modelform", "exposed"),
                                   ("modelform", "hidden")])
        self.assertEqual(st("F"), [("admin", "hidden")])  # no add/change permission
        self.assertEqual(st("G"), [("admin", "hidden")])  # inherits fields from NamesOnly
        self.assertEqual(st("H"), [("inline", "exposed")])
        self.assertEqual(st("I"), [("admin", "exposed")])
        self.assertEqual(vi.series, (4, 2))
        self.assertEqual(v["CVE-2026-124827"].status, report.AFFECTED)


class StockAdmins(unittest.TestCase):
    def test_django_admin_class_passed_to_register_is_the_default_form(self):
        import tempfile, textwrap
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "world"))
            with open(os.path.join(d, "world", "models.py"), "w") as fh:
                fh.write("from django.contrib.gis.db import models\nclass Elevation(models.Model):\n"
                         "    rast = models.RasterField()\n")
            with open(os.path.join(d, "world", "admin.py"), "w") as fh:
                fh.write(textwrap.dedent("""
                    from django.contrib.gis import admin
                    from .models import Elevation
                    admin.site.register(Elevation, admin.GeoModelAdmin)
                    """))
            routes = report.raster_routes(astscan.scan(d))
        (rt,) = routes[("Elevation", "rast")][1]
        self.assertEqual((rt.kind, rt.status), ("admin", "exposed"))
        self.assertIn("GeoModelAdmin", rt.why)


class Hardened(unittest.TestCase):
    def test_fixed_version_and_hidden_field(self):
        proj, vi, v, code = run("geo_hardened")
        self.assertEqual(vi.state, "fixed")
        self.assertEqual(v["CVE-2026-124827"].status, report.FIXED)
        self.assertEqual(code, 0)

    def test_fixed_version_but_field_still_editable_is_review(self):
        proj = astscan.scan(os.path.join(FIX, "admin_variants"))
        vi = report.VersionInfo("fixed", "test", (5, 2))
        v = {x.cve.id: x for x in report.verdicts(proj, vi)}
        self.assertEqual(v["CVE-2026-124827"].status, report.REVIEW)  # I.rast sets editable=True
        self.assertIn("fetch URLs", v["CVE-2026-124827"].summary)


class Plain(unittest.TestCase):
    def test_no_gis(self):
        proj, vi, v, code = run("plain")
        self.assertEqual(v["CVE-2026-124827"].status, report.NOT_FOUND)
        self.assertIn("not enabled", v["CVE-2026-124827"].summary)
        self.assertEqual(v["CVE-2026-132092"].status, report.NOT_FOUND)  # literal two-value range, literal names
        self.assertEqual(v["CVE-2026-115868"].status, report.NOT_FOUND)  # used, but not in an attribute
        self.assertEqual(v["CVE-2026-127929"].status, report.APPLIES)
        self.assertEqual(vi.state, "unknown")
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
