import json
import sqlite3
import unittest
from pathlib import Path

from vxis.evaluation.registry import register, replay


class RegistryTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[2] / "tools" / "report_qa"
        self.m, self.a, self.b = [
            json.loads((root / f"{n}.json").read_text()) for n in ("manifest", "base", "candidate")
        ]
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)

    def save(self):
        return register(self.db, self.m, self.a, "record-1", "editor", "wrong snapshot")

    def test_recurrence(self):
        self.assertEqual(self.save(), "registered")
        self.assertEqual(self.save(), "already registered")
        self.assertEqual(len(replay(self.db, self.m, self.a)), 1)
        self.assertEqual(replay(self.db, self.m, self.a)[0]["current"], "citation")
        self.assertEqual(replay(self.db, self.m, self.b)[0]["current"], "pass")
        self.b["records"].pop(1)
        self.assertEqual(replay(self.db, self.m, self.b)[0]["current"], "missing")

    def test_drift(self):
        self.save()
        self.m["cases"][1]["source"] = "different"
        self.assertRaises(ValueError, replay, self.db, self.m, self.b)

    def test_private(self):
        self.m["cases"][1]["split"] = "blind"
        self.assertRaises(ValueError, self.save)

    def test_no_defect(self):
        self.a = self.b
        self.assertRaises(ValueError, self.save)

    def test_self_review(self):
        self.assertRaises(
            ValueError, register, self.db, self.m, self.a, "record-1", " WRITER ", "note"
        )
