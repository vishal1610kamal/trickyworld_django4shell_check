import contextlib
import io
import json
import os
import unittest

from d4scheck import cli

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")


def run(*argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = cli.main(list(argv))
    return code, buf.getvalue()


class Cli(unittest.TestCase):
    def test_scan_text(self):
        code, out = run("scan", os.path.join(FIX, "geo_affected"))
        self.assertEqual(code, 2)
        self.assertIn("[AFFECTED] CVE-2026-124827 Django4Shell", out)
        self.assertIn("4.2.30 -> 5.0.14 -> 5.1.15 -> 5.2.20", out)
        self.assertIn("nothing was imported or run", out)

    def test_scan_json(self):
        code, out = run("scan", os.path.join(FIX, "geo_hardened"), "--json")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(data["django"]["state"], "fixed")
        self.assertEqual({v["cve"] for v in data["verdicts"]} and len(data["verdicts"]), 7)

    def test_versions(self):
        code, out = run("versions")
        self.assertIn("5.2.20", out)
        self.assertIn("4.2.30", out)
        code, out = run("versions", "4.2.11")
        self.assertEqual(code, 1)
        self.assertIn("unsupported", out)
        code, out = run("versions", "6.1.4")
        self.assertEqual(code, 0)
        code, out = run("versions", "--json")
        self.assertEqual(len(json.loads(out)["cves"]), 7)

    def test_traces_clean(self):
        code, out = run("traces", os.path.join(FIX, "plain"))
        self.assertEqual(code, 0)
        self.assertIn("Nothing found", out)

    def test_missing_folder(self):
        code, _ = run("scan", os.path.join(FIX, "nope"))
        self.assertEqual(code, 3)


if __name__ == "__main__":
    unittest.main()
