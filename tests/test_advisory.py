import unittest

from d4scheck import advisory as A


class ParseAndStatus(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(A.parse("5.2.20"), (5, 2, 20, ""))
        self.assertEqual(A.parse("4.2"), (4, 2, 0, ""))
        self.assertEqual(A.parse("6.2.dev20261201"), (6, 2, 0, "dev20261201"))
        self.assertEqual(A.parse("6.1.4rc1"), (6, 1, 4, "rc1"))
        self.assertIsNone(A.parse("latest"))

    def test_fixed_releases(self):
        for v in ("5.2.20", "5.2.21", "6.0.11", "6.1.4", "6.1.10"):
            self.assertTrue(A.status(v).fixed, v)
            self.assertTrue(A.status(v).supported, v)

    def test_unfixed_supported(self):
        st = A.status("5.2.19")
        self.assertFalse(st.fixed)
        self.assertEqual(st.fix, "5.2.20")
        self.assertIn("April 2028", st.note)
        self.assertFalse(A.status("6.0.10").fixed)
        self.assertFalse(A.status("6.1.3").fixed)
        self.assertFalse(A.status("6.1.4rc1").fixed)

    def test_unsupported_series(self):
        st = A.status("4.2.30")
        self.assertFalse(st.fixed)
        self.assertFalse(st.supported)
        self.assertIn("7 April 2026", st.note)
        self.assertIn("4.2.30", st.note)
        self.assertFalse(A.status("5.1.15").supported)
        self.assertFalse(A.status("3.2.25").fixed)
        self.assertFalse(A.status("2.2.28").fixed)

    def test_future_and_dev(self):
        self.assertTrue(A.status("6.2.0").fixed)
        self.assertIsNone(A.status("6.2.dev20261130").fixed)
        self.assertTrue(A.status("2028.1").fixed)

    def test_seven_cves(self):
        self.assertEqual(len(A.CVES), 7)
        self.assertEqual([c.id for c in A.CVES if c.django_severity == "high"],
                         ["CVE-2026-124827", "CVE-2026-132092"])
        d4s = A.BY_ID["CVE-2026-124827"]
        self.assertEqual((d4s.cvss31, d4s.cvss40, d4s.nickname), (8.8, 8.7, "Django4Shell"))
        self.assertEqual(A.BY_ID["CVE-2026-132092"].cvss31, 9.8)


class Specs(unittest.TestCase):
    def test_pep440_ranges(self):
        self.assertEqual(A.judge_spec(">=4.2,<5.0")[0], "blocks-fix")
        self.assertEqual(A.judge_spec("~=4.2.0")[0], "blocks-fix")
        self.assertEqual(A.judge_spec("~=4.2")[0], "blocks-fix")
        self.assertEqual(A.judge_spec("<5.2.20")[0], "blocks-fix")
        self.assertEqual(A.judge_spec("~=5.2.0")[0], "allows-fix")
        self.assertEqual(A.judge_spec(">=5.2.20")[0], "allows-fix")
        self.assertIn("fixed and unfixed", A.judge_spec(">=5.2.20")[1])  # 6.0.10 also satisfies it
        self.assertIn("only allows", A.judge_spec(">=6.1.4")[1])
        self.assertIn("only allows", A.judge_spec("~=5.2.20")[1])
        self.assertEqual(A.judge_spec(">=4.2")[0], "allows-fix")
        self.assertEqual(A.judge_spec("*")[0], "allows-fix")
        self.assertEqual(A.judge_spec("==4.2.*")[0], "blocks-fix")

    def test_poetry_operators(self):
        self.assertEqual(A.judge_spec("^4.2")[0], "blocks-fix")
        self.assertEqual(A.judge_spec("^5.2")[0], "allows-fix")
        self.assertEqual(A.judge_spec("~5.2")[0], "allows-fix")
        self.assertEqual(A.judge_spec("~4.2")[0], "blocks-fix")
        self.assertEqual(A.judge_spec(">=4.2 <5.0")[0], "blocks-fix")

    def test_exact(self):
        self.assertEqual(A.judge_spec("==5.2.20")[0], "exact")
        self.assertEqual(A.judge_spec("4.2.11")[0], "exact")
        self.assertTrue(A.spec_allows("==5.2.20", "5.2.20"))
        self.assertFalse(A.spec_allows("==5.2.20", "5.2.19"))
        self.assertFalse(A.spec_allows("!=5.2.20,>=5.2.19,<5.2.21", "5.2.20"))


if __name__ == "__main__":
    unittest.main()
