"""Check the tool's built-in facts against the primary sources. Off by default: D4S_LIVE=1 python3 -m unittest"""

import json
import os
import re
import unittest
import urllib.request

from d4scheck import advisory

LIVE = os.environ.get("D4S_LIVE") == "1"
UA = {"User-Agent": "d4scheck-tests/1.0"}


def get(url: str) -> str:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return r.read().decode("utf-8", "replace")


@unittest.skipUnless(LIVE, "set D4S_LIVE=1 to check against djangoproject.com, CVE.org and PyPI")
class Live(unittest.TestCase):
    def test_weblog_post(self):
        text = get("https://www.djangoproject.com/weblog/2026/dec/02/security-releases/")
        for c in advisory.CVES:
            self.assertIn(c.id, text)
        for v in ("6.1.4", "6.0.11", "5.2.20"):
            self.assertIn(v, text)
        self.assertEqual(text.count("This issue has severity"), len(advisory.CVES))

    def test_cve_records(self):
        for c in advisory.CVES:
            rec = json.loads(get(f"https://cveawg.mitre.org/api/cve/{c.id}"))
            metrics = rec["containers"]["cna"]["metrics"]
            sev = [m["other"]["content"]["value"] for m in metrics if "other" in m]
            v31 = [m["cvssV3_1"]["baseScore"] for m in metrics if "cvssV3_1" in m]
            v40 = [m["cvssV4_0"]["baseScore"] for m in metrics if "cvssV4_0" in m]
            self.assertEqual((sev, v31, v40), ([c.django_severity], [c.cvss31], [c.cvss40]), c.id)

    def test_pypi_releases(self):
        data = json.loads(get("https://pypi.org/pypi/Django/json"))
        releases = set(data["releases"])
        for v in ("5.2.20", "6.0.11", "6.1.4"):
            self.assertIn(v, releases)
        newest_42 = max((r for r in releases if re.fullmatch(r"4\.2\.\d+", r)), key=lambda r: int(r.split(".")[2]))
        self.assertEqual(newest_42, "4.2.30")

    def test_download_page_support_table(self):
        text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", get("https://www.djangoproject.com/download/")))
        self.assertRegex(text, r"4\.2 LTS 4\.2\.30 December 4, 2023 April 7, 2026")
        self.assertRegex(text, r"5\.2 LTS 5\.2\.\d+ December 3, 2025 April 2028")


if __name__ == "__main__":
    unittest.main()
