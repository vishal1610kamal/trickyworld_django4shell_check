"""census without the network: a fake API with canned search pages and repository trees."""

import os
import unittest
from unittest import mock

from d4scheck import census

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")


def item(repo, path, fork=False):
    return {"repository": {"full_name": repo, "fork": fork}, "path": path}


class FakeApi(census.Api):
    def __init__(self, pages):
        super().__init__(pause=0)
        self.pages = pages
        self.calls = []

    def get(self, path, params=None):
        self.calls.append((path, params))
        if path == "/search/code":
            return self.pages.get((params["q"], params["page"]), {"total_count": 0, "items": []})
        if path.startswith("/repos/") and "/git/trees/" in path:
            return {"tree": [{"type": "blob", "path": p, "size": 100, "sha": p} for p in self.tree]}
        if path.startswith("/repos/") and "/git/blobs/" in path:
            import base64
            rel = path.split("/git/blobs/", 1)[1]
            with open(os.path.join(self.root, rel), "rb") as fh:
                return {"content": base64.b64encode(fh.read()).decode(), "encoding": "base64"}
        if path.startswith("/repos/"):
            return {"default_branch": "main", "archived": False, "pushed_at": "2025-03-01T00:00:00Z"}
        raise AssertionError(path)


class Search(unittest.TestCase):
    def test_counts_drop_vendored_copies(self):
        q1, q2, q3 = census.QUERIES
        pages = {
            (q1, 1): {"total_count": 4, "items": [item("a/app", "geo/models.py"),
                                                 item("b/vendored", "lib/python3.8/site-packages/x/models.py"),
                                                 item("c/django-copy", "django/contrib/gis/db/models/fields.py"),
                                                 item("a/app", "geo/models.py")]},
            (q2, 1): {"total_count": 1, "items": [item("d/lib", "raster/models.py")]},
            (q3, 1): {"total_count": 2, "items": [item("a/app", "geo/migrations/0001_initial.py"),
                                                 item("e/old", "x/migrations/0002_auto.py", fork=True)]},
        }
        counts, repos = census.search(FakeApi(pages), pages=3)
        self.assertEqual(repos, ["a/app", "d/lib", "e/old"])
        self.assertEqual(counts["own_code_repos"], 3)
        self.assertEqual(counts["vendored_repos"], 2)
        self.assertEqual(counts["own_code_repos_that_are_forks"], 1)
        self.assertEqual(counts["own_code_repo_kinds"],
                         {"models_and_migrations": 1, "models_only": 1, "migrations_only": 1, "other_files": 0})
        self.assertNotIn("a/app", str(counts))  # counts carry no names

    def test_wanted_files(self):
        self.assertTrue(census.wanted("geo/models.py", 10))
        self.assertTrue(census.wanted("geo/admin/raster.py", 10))
        self.assertTrue(census.wanted("config/settings/production.py", 10))
        self.assertFalse(census.wanted("geo/urls.py", 10))
        self.assertTrue(census.wanted("requirements/base.txt", 10))
        self.assertFalse(census.wanted("geo/migrations/0001_initial.py", 10))
        self.assertFalse(census.wanted("venv/lib/python3.10/site-packages/django/contrib/gis/admin.py", 10))
        self.assertFalse(census.wanted("geo/models.py", 10_000_000))
        self.assertFalse(census.wanted("geo/utils.py", 10))


class Exposure(unittest.TestCase):
    def test_scan_repo_from_fixture(self):
        root = os.path.join(FIX, "geo_affected")
        api = FakeApi({})
        api.use_gh = True  # signed in: files come through the blob API
        api.root = root
        api.tree = []
        for dirpath, _, files in os.walk(root):
            for f in files:
                api.tree.append(os.path.relpath(os.path.join(dirpath, f), root))

        def no_raw(*a, **k):
            raise AssertionError("a signed-in census must not use raw downloads")

        with mock.patch.object(census, "_fetch_raw", no_raw), mock.patch("sys.stderr"):
            result = census.exposure(api, ["x/geo"])
        self.assertEqual(result["repos_scanned"], 1)
        self.assertEqual(result["exposed"], 1)
        self.assertEqual(result["exposed_by_route_kind"], {"admin": 1, "modelform": 1, "serializer": 1, "view": 1})
        self.assertEqual(result["django_series"], {"4.2": 1})
        self.assertEqual(result["django_state"]["unfixed"], 1)


class Incomplete(unittest.TestCase):
    def test_failed_downloads_make_an_error_not_a_clean_result(self):
        api = FakeApi({})
        api.use_gh = True
        api.tree = ["geo/models.py", "geo/admin.py"]

        def flaky(api_, repo, sha, dest):
            return sha == "geo/models.py" and census._save(b"x = 1\n", dest)

        with mock.patch.object(census, "_fetch_blob", flaky), mock.patch("sys.stderr"):
            result = census.exposure(api, ["x/geo"])
        self.assertEqual((result["repos_scanned"], result["errors"]), (0, 1))


if __name__ == "__main__":
    unittest.main()
