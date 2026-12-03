import os
import tempfile
import textwrap
import unittest

from d4scheck import astscan

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")


def project(files: dict) -> astscan.Project:
    with tempfile.TemporaryDirectory() as d:
        for rel, text in files.items():
            path = os.path.join(d, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(textwrap.dedent(text))
        return astscan.scan(d)


class Models(unittest.TestCase):
    def setUp(self):
        self.p = astscan.scan(os.path.join(FIX, "geo_affected"))

    def test_raster_fields_aliases_and_inheritance(self):
        m = self.p.models
        self.assertEqual([r.name for r in m["Elevation"].raster], ["rast"])
        self.assertEqual([r.name for r in m["Landcover"].raster], ["grid"])  # imported as Raster
        self.assertTrue(m["BaseTile"].abstract)
        self.assertEqual([r.name for r in m["SatelliteTile"].raster], ["tile"])  # inherited from abstract parent
        self.assertNotIn("Order", [n for n, x in m.items() if x.raster])

    def test_mti_and_o2o(self):
        self.assertTrue(astscan.is_mti_child(self.p, self.p.models["Restaurant"]))
        self.assertFalse(astscan.is_mti_child(self.p, self.p.models["SatelliteTile"]))  # abstract parent
        self.assertEqual(self.p.models["Profile"].o2o_pk[0][0], "user")

    def test_registrations(self):
        regs = sorted((m, a) for m, a, _ in self.p.registrations)
        self.assertEqual(regs, [("Elevation", None), ("Landcover", "LandcoverAdmin"), ("Profile", None),
                                ("Restaurant", None), ("SatelliteTile", "SatelliteTileAdmin")])

    def test_settings(self):
        self.assertIn("django.contrib.gis", self.p.apps)
        self.assertIn("rest_framework", self.p.apps)  # INSTALLED_APPS += [...]
        self.assertIn("django.middleware.cache.UpdateCacheMiddleware", self.p.middleware)

    def test_forms_serializers_views(self):
        kinds = {(f.kind, f.name, f.model) for f in self.p.forms}
        self.assertIn(("modelform", "ElevationForm", "Elevation"), kinds)
        self.assertIn(("serializer", "LandcoverSerializer", "Landcover"), kinds)
        self.assertIn(("view", "UploadElevation", "Elevation"), kinds)

    def test_sql_patterns(self):
        self.assertEqual(len(self.p.ranges), 1)
        self.assertEqual([n for n, _ in self.p.bilateral], ["BilateralUpper"])
        self.assertTrue(any("values(*cols)" in w for _, w in self.p.dynamic_names))

    def test_templates_and_ogr(self):
        self.assertEqual([(str(l), t) for l, t in self.p.templates_attr], [("maps/templates/maps/list.html:3", "a")])
        self.assertEqual(len(self.p.templates_any), 2)
        self.assertTrue(self.p.ogr)
        self.assertTrue(self.p.cache_page)

    def test_request_assignment(self):
        hits = [(a, r) for a, _, r in self.p.attr_assignments if a == "rast"]
        self.assertEqual(hits, [("rast", True)])


class Edges(unittest.TestCase):
    def test_migrations_are_not_models(self):
        p = astscan.scan(os.path.join(FIX, "admin_variants"))
        self.assertNotIn("Old", p.models)
        self.assertNotIn("Migration", p.models)

    def test_ranges(self):
        p = project({"v.py": """
            def f(qs, a, b, vals):
                qs.filter(price__range=(a, b))
                qs.filter(price__range=[1, 2, 3])
                qs.filter(price__range=[*vals])
                qs.filter(**{"day__range": (a, b)})
                qs.filter(**{"day__range": vals})
                qs.filter(**{f"{a}__range": vals})
            """})
        whats = [w for _, w in p.ranges]
        self.assertEqual(len(whats), 4)
        self.assertTrue(any("3 values" in w for w in whats))
        self.assertTrue(any("built at run time" in w for w in whats))

    def test_dynamic_names(self):
        p = project({"v.py": """
            from django.db.models import Count, F
            def f(qs, cols, key, extra):
                qs.values("a", "b")
                qs.values(F("a"))
                qs.annotate(Count("x"))
                qs.values(*cols)
                qs.values_list(key)
                qs.annotate(**extra)
                qs.order_by(f"-{key}")
                qs.filter(**{key: 1})
            """})
        whats = sorted(w.split("(")[0] for _, w in p.dynamic_names)
        self.assertEqual(whats, ["annotate", "filter", "order_by", "values", "values_list"])

    def test_conditional_definitions_are_merged(self):
        p = project({"models.py": """
            from django.contrib.gis.db import models
            import django
            if django.VERSION < (1, 9):
                class Pizzeria(models.Model):
                    hq = models.PointField()
            else:
                class Pizzeria(models.Model):
                    hq = models.PointField()
                    rast = models.RasterField()
            """})
        self.assertEqual([r.name for r in p.models["Pizzeria"].raster], ["rast"])

    def test_ogr_needs_gis_import(self):
        p = project({"a.py": "from somewhere import DataSource\nDataSource('x')\n",
                     "b.py": "from django.contrib.gis.gdal import DataSource\nDataSource('x')\n"})
        self.assertEqual([l.path for l in p.ogr], ["b.py"])

    def test_settings_append_and_concat(self):
        p = project({"settings.py": """
            BASE_APPS = ("django.contrib.admin",)
            INSTALLED_APPS = list(BASE_APPS) + ["app"]
            INSTALLED_APPS.append("django.contrib.gis")
            MIDDLEWARE_CLASSES = ["django.middleware.cache.CacheMiddleware"]
            """})
        self.assertIn("django.contrib.gis", p.apps)
        self.assertIn("django.contrib.admin", p.apps)
        self.assertIn("django.middleware.cache.CacheMiddleware", p.middleware)

    def test_syntax_error_is_reported_not_fatal(self):
        p = project({"bad.py": "def (:\n", "good.py": "x = 1\n"})
        self.assertEqual(p.unparsed, ["bad.py"])
        self.assertEqual(p.files, 1)

    def test_same_named_classes_do_not_loop(self):
        p = project({"a.py": "class GeoAdmin(GeoAdmin):\n    pass\n", "b.py": "class GeoAdmin(GeoAdmin):\n    x = 1\n",
                     "c.py": "class Form(Form):\n    class Meta:\n        model = X\n"})
        self.assertEqual(p.files, 3)

    def test_skips_virtualenvs(self):
        p = project({".venv/pyvenv.cfg": "home = /x\n",
                     ".venv/lib/python3.12/site-packages/django/contrib/gis/db/models/fields.py":
                         "class RasterField:\n    pass\nclass M(Model):\n    r = RasterField()\n",
                     "app/models.py": "x = 1\n"})
        self.assertEqual(p.files, 1)
        self.assertFalse(p.models)


class Bilateral(unittest.TestCase):
    def test_unaccent_in_is_flagged(self):
        p = project({"v.py": """
            def f(qs, names, key):
                qs.filter(name__unaccent__in=names)
                qs.filter(**{"city__unaccent__in": names})
                qs.filter(name__unaccent__icontains=key)
                qs.filter(name__in=names)
            """})
        self.assertEqual([w for _, w in p.bilateral_in], ["name__unaccent__in", "city__unaccent__in"])


if __name__ == "__main__":
    unittest.main()
