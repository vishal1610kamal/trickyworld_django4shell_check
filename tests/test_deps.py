import json
import os
import tempfile
import unittest

from d4scheck import deps

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")


def write(path, text):
    with open(path, "w") as fh:
        fh.write(text)


class RequirementLines(unittest.TestCase):
    def specs(self, text):
        return [f.spec for f in deps.scan_requirement_text("r.txt", text)]

    def test_matches_django_only(self):
        text = ("Django==4.2.11  # LTS\ndjango-filter==23.5\ndjangorestframework==3.15\ndjango_extensions==3.2\n"
                "Django[argon2]==5.2.20\n# Django==1.0\n")
        self.assertEqual(self.specs(text), ["==4.2.11", "==5.2.20"])

    def test_ranges_and_bare(self):
        self.assertEqual(self.specs("django>=4.2,<5.0\n"), [">=4.2,<5.0"])
        self.assertEqual(self.specs("Django ~= 5.2.0 \\\n    --hash=sha256:abc\n"), ["~=5.2.0"])
        self.assertEqual(self.specs("Django\n"), ["*"])
        self.assertEqual(self.specs('install_requires=["Django>=4.2,<5", "requests"]\n'), [">=4.2,<5"])

    def test_verdicts(self):
        f = deps._judge(deps.Finding("r", 1, "pin", "==4.2.11"))
        self.assertEqual(f.verdict, "unfixed")
        f = deps._judge(deps.Finding("r", 1, "pin", "==5.2.20"))
        self.assertEqual(f.verdict, "fixed")
        f = deps._judge(deps.Finding("r", 1, "pin", ">=4.2,<5"))
        self.assertEqual(f.verdict, "blocks-fix")


class OtherFormats(unittest.TestCase):
    def test_pyproject_pep621_and_poetry(self):
        text = ('[project]\ndependencies = [\n  "Django>=5.2,<6",\n  "django-environ",\n]\n'
                '[tool.poetry.dependencies]\ndjango = "^4.2"\nDjango-Ninja = "1.0"\n'
                '[tool.poetry.group.dev.dependencies]\ndjango = {version = "~5.2", extras = ["argon2"]}\n')
        self.assertEqual([f.spec for f in deps.scan_pyproject("p", text)], [">=5.2,<6", "^4.2", "~5.2"])

    def test_pipfile(self):
        text = '[packages]\ndjango = "==4.2.11"\ndjango-cors-headers = "*"\n'
        self.assertEqual([f.spec for f in deps.scan_pipfile("P", text)], ["==4.2.11"])

    def test_pipfile_lock(self):
        text = json.dumps({"default": {"django": {"version": "==5.2.19"}, "asgiref": {"version": "==3.8"}}})
        found = deps.scan_pipfile_lock("Pipfile.lock", text)
        self.assertEqual([(f.kind, f.spec) for f in found], [("lock", "5.2.19")])

    def test_toml_locks(self):
        for name in ("poetry.lock", "uv.lock", "pdm.lock"):
            text = '[[package]]\nname = "django-filter"\nversion = "24.1"\n\n[[package]]\nname = "django"\n' \
                   'version = "6.1.3"\nsource = { registry = "https://pypi.org/simple" }\n'
            self.assertEqual([f.spec for f in deps.scan_toml_lock(name, text)], ["6.1.3"])

    def test_conda_and_docker(self):
        self.assertEqual([f.spec for f in deps.scan_conda("e", "dependencies:\n  - python=3.12\n  - django=4.2.11\n")],
                         ["==4.2.11"])
        self.assertEqual([f.spec for f in deps.scan_dockerfile("D", "RUN pip install --no-cache-dir Django==5.2.19 gunicorn\n")],
                         ["==5.2.19"])

    def test_dispatch(self):
        self.assertEqual(deps.dispatch("requirements/production.txt"), "requirements")
        self.assertEqual(deps.dispatch("requirements-dev.in"), "requirements")
        self.assertEqual(deps.dispatch("docs/notes.txt"), None)
        self.assertEqual(deps.dispatch("Dockerfile.prod"), "dockerfile")
        self.assertEqual(deps.dispatch("uv.lock"), "toml_lock")


class Installed(unittest.TestCase):
    def test_dist_info_in_project_venv(self):
        with tempfile.TemporaryDirectory() as d:
            venv = os.path.join(d, ".venv")
            sp = os.path.join(venv, "lib", "python3.12", "site-packages")
            os.makedirs(os.path.join(sp, "django-5.2.19.dist-info"))
            write(os.path.join(venv, "pyvenv.cfg"), "home = /x\n")
            write(os.path.join(sp, "django-5.2.19.dist-info", "METADATA"),
                  "Metadata-Version: 2.4\nName: Django\nVersion: 5.2.19\n")
            write(os.path.join(d, "requirements.txt"), "Django>=5.2\n")
            found = deps.scan(d)
            kinds = {f.kind: f for f in found}
            self.assertEqual(kinds["installed"].spec, "5.2.19")
            self.assertEqual(kinds["installed"].verdict, "unfixed")
            state, detail = deps.summary(found)
            self.assertEqual(state, "unfixed")
            self.assertIn("5.2.20", detail)

    def test_distro_package_note(self):
        with tempfile.TemporaryDirectory() as d:
            sp = os.path.join(d, "usr", "lib", "python3", "dist-packages")
            os.makedirs(os.path.join(sp, "Django-4.2.11.egg-info"))
            write(os.path.join(sp, "Django-4.2.11.egg-info", "PKG-INFO"), "Name: Django\nVersion: 4.2.11\n")
            found = deps.installed_versions([sp], d)
            self.assertTrue(found[0].extra["distro_package"])
            self.assertIn("security tracker", found[0].note)


class Summary(unittest.TestCase):
    def test_fixture_projects(self):
        self.assertEqual(deps.summary(deps.scan(os.path.join(FIX, "geo_affected")))[0], "unfixed")
        self.assertEqual(deps.summary(deps.scan(os.path.join(FIX, "geo_hardened")))[0], "fixed")
        self.assertEqual(deps.summary(deps.scan(os.path.join(FIX, "plain")))[0], "unknown")
        self.assertEqual(deps.summary(deps.scan(os.path.join(FIX, "admin_variants")))[0], "unfixed")

    def test_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(deps.summary(deps.scan(d))[0], "unknown")


if __name__ == "__main__":
    unittest.main()
