import json
from pathlib import Path
import unittest
from vxis.evaluation.report_qa import compare


class TestReports(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[2] / "tools" / "report_qa"
        self.m, self.a, self.b = [
            json.loads((root / f"{n}.json").read_text()) for n in ["manifest", "base", "candidate"]
        ]
        self.rows = self.b["records"]

    def holds(self):
        return compare(self.m, self.a, self.b)["holds"]

    def test_reference(self):
        self.assertFalse(self.holds())

    def test_silent(self):
        self.rows.clear()
        self.assertTrue(self.holds())

    def test_parrot(self):
        self.rows[0]["decision"] = self.rows[0]["source"]
        self.assertRaises(ValueError, self.holds)

    def test_overconfident(self):
        self.rows[0].update(confidence=1, decision="contradicted")
        self.assertIn("document/golden confidence regression", self.holds())

    def test_duplicates(self):
        self.rows.extend(self.rows * 99)
        self.assertTrue(self.holds())

    def test_random_wrong(self):
        self.rows[2]["decision"] = "insufficient"
        self.assertIn("document/blind accuracy regression", self.holds())

    def test_selective(self):
        self.rows.pop()
        self.assertTrue(self.holds())

    def test_empty(self):
        del self.b["records"]
        self.assertRaises(KeyError, self.holds)

    def test_public_only(self):
        self.rows.pop(2)
        self.assertIn("document/blind incomplete", self.holds())

    def test_unknown_and_na(self):
        self.m["cases"][0]["label"] = "unknown"
        self.m["cases"][1]["label"] = "na"
        self.assertTrue(self.holds())

    def test_mismatch(self):
        self.b["revision"] = 2
        self.assertRaises(ValueError, self.holds)
