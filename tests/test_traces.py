import os
import tempfile
import unittest

from d4scheck import traces

ESRI_HDR = "BYTEORDER      I\nLAYOUT         BIL\nNROWS          1\nNCOLS          64\nNBANDS         1\nNBITS          8\n"


def touch(path, text=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


class Traces(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_clean_project(self):
        touch(os.path.join(self.d, "app", "models.py"), "x = 1\n")
        touch(os.path.join(self.d, "media", "maps", "dem.tif"), "")
        self.assertEqual(traces.check([self.d]), [])

    def test_startup_file_in_project_root(self):
        touch(os.path.join(self.d, "manage.py"))
        touch(os.path.join(self.d, "sitecustomize.py"), "pass\n")
        hits = traces.check([self.d])
        self.assertEqual([(h.level, os.path.basename(h.path)) for h in hits], [("HIGH", "sitecustomize.py")])

    def test_gdal_sidecars_next_to_code(self):
        touch(os.path.join(self.d, "manage.py"))
        touch(os.path.join(self.d, "sitecustomize.py"), "pass\n")
        touch(os.path.join(self.d, "sitecustomize.hdr"), ESRI_HDR)
        touch(os.path.join(self.d, "sitecustomize.prj"), 'GEOGCS["GCS_WGS_1984"]\n')
        hits = traces.check([self.d])
        names = {(h.level, os.path.basename(h.path)) for h in hits}
        self.assertIn(("HIGH", "sitecustomize.hdr"), names)
        self.assertIn(("HIGH", "sitecustomize.prj"), names)
        hdr = [h for h in hits if h.path.endswith(".hdr")][0]
        self.assertIn("ESRI raster header", hdr.why)

    def test_hdr_alone_in_code_folder(self):
        touch(os.path.join(self.d, "app", "__init__.py"))
        touch(os.path.join(self.d, "app", "x.hdr"), ESRI_HDR)
        hits = traces.check([self.d])
        self.assertEqual([h.level for h in hits], ["MEDIUM"])

    def test_raster_data_folder_is_quiet(self):
        touch(os.path.join(self.d, "data", "dem.bil"))
        touch(os.path.join(self.d, "data", "dem.hdr"), ESRI_HDR)
        self.assertEqual(traces.check([self.d]), [])

    def test_site_packages_owned_and_unowned(self):
        sp = os.path.join(self.d, "venv", "lib", "python3.12", "site-packages")
        touch(os.path.join(sp, "distutils-precedence.pth"), "import os\n")
        touch(os.path.join(sp, "evil.pth"), "import os\n")
        touch(os.path.join(sp, "setuptools-80.0.dist-info", "RECORD"),
              "distutils-precedence.pth,sha256=x,1\nsetuptools/__init__.py,,\n")
        touch(os.path.join(sp, "sitecustomize.py"), "")
        hits = traces.check([os.path.join(self.d, "venv")])
        got = {(h.level, os.path.basename(h.path)) for h in hits}
        self.assertEqual(got, {("MEDIUM", "evil.pth"), ("HIGH", "sitecustomize.py")})

    def test_code_in_upload_folder_and_since(self):
        touch(os.path.join(self.d, "media", "uploads", "shell.py"), "")
        touch(os.path.join(self.d, "app", "views.py"), "")
        hits = traces.check([self.d], since="2000-01-01")
        got = {(h.level, os.path.basename(h.path)) for h in hits}
        self.assertIn(("MEDIUM", "shell.py"), got)
        self.assertIn(("INFO", "views.py"), got)


if __name__ == "__main__":
    unittest.main()
