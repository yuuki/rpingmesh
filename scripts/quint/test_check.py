"""Tests of the verdicts of check.py: a tool that stops for another reason than
the expected one must never count as the expected outcome."""

import json
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
PASSED = ("Model checking completed. No error has been found.\n"
          "802 states generated, 48 distinct states found, 0 states left on queue.\n"
          "The depth of the complete state graph search is 8.\n"
          "[ok] No violation found (769ms).\n")
VIOLATED = ("Error: Invariant q_inv is violated.\n"
            "418 states generated, 83 distinct states found, 58 states left on queue.\n"
            "error: found a counterexample\n")


def a_check(expect="pass", **kwargs):
    kwargs.setdefault("invariants", ("P",))
    return check.Check(spec="s.qnt", main="m", expect=expect, **kwargs)


class VerdictTest(unittest.TestCase):
    def ok(self, c, status, output):
        return check.verdict(c, status, output)[0]

    def test_tlc_pass(self):
        self.assertTrue(self.ok(a_check(), 0, PASSED))
        self.assertFalse(self.ok(a_check(), 1, VIOLATED))
        self.assertFalse(self.ok(a_check(), 0, ""))

    def test_tlc_pass_needs_a_complete_search_with_steps(self):
        self.assertFalse(self.ok(a_check(), 0, PASSED.replace("0 states left", "5 states left")))
        self.assertFalse(self.ok(a_check(), 0, PASSED.replace("48 distinct", "1 distinct")))

    def test_tlc_counterexample(self):
        temporal = VIOLATED.replace("Invariant q_inv is", "Temporal property q_temporalProps was")
        for expect in ("violation", "reachable"):
            self.assertTrue(self.ok(a_check(expect), 1, VIOLATED))
            self.assertTrue(self.ok(a_check(expect, invariants=(), temporal="T"), 1, temporal))
            self.assertFalse(self.ok(a_check(expect), 0, PASSED))
            self.assertFalse(self.ok(a_check(expect), 1, "Error: Deadlock reached.\nerror: found a counterexample\n"))
            self.assertFalse(self.ok(a_check(expect), 1, "java.lang.OutOfMemoryError\n"))

    def test_apalache(self):
        passing, violating = (a_check(e, backend="apalache", steps=5) for e in ("pass", "violation"))
        violated = "state invariant 0 violated.\nerror: found a counterexample\n"
        self.assertTrue(self.ok(passing, 0, "[ok] No violation found (3ms).\n"))
        self.assertFalse(self.ok(passing, 1, violated))
        self.assertTrue(self.ok(violating, 1, violated))
        self.assertFalse(self.ok(violating, 1, "reached a deadlock\nerror: found a counterexample\n"))


class ManifestTest(unittest.TestCase):
    def test_the_manifest_of_the_repository(self):
        checks = check.parse_manifest(json.loads((REPO / "specs" / "checks.json").read_text()))
        specs = {c.spec for c in checks}
        self.assertEqual(specs, {p.name for p in (REPO / "specs").glob("*.qnt")})
        for spec in specs:
            text = (REPO / "specs" / spec).read_text()
            mine = [c for c in checks if c.spec == spec]
            check.check_temporal(mine, text)
            for c in mine:
                self.assertIn(f"module {c.main} {{", text)
                for name in (*c.invariants, *filter(None, [c.temporal])):
                    self.assertRegex(text, rf"\b(val|temporal) {name}: bool =")

    def test_ci_checks_every_model(self):
        workflow = (REPO / ".github" / "workflows" / "test.yml").read_text()
        models = re.search(r"^ +model: \[([^]]*)\]$", workflow, re.MULTILINE)
        self.assertIsNotNone(models)
        self.assertEqual(sorted(f"{m.strip()}.qnt" for m in models.group(1).split(",")),
                         sorted(p.name for p in (REPO / "specs").glob("*.qnt")))

    def test_rejects_a_state_property_as_temporal(self):
        source = "  temporal Live: bool = eventually(x)\n  val Safe: bool = x\n  // temporal Old: bool = x\n"
        check.check_temporal([a_check(invariants=(), temporal="Live"), a_check()], source)
        for name in ("Safe", "Old", "Missing"):
            with self.assertRaises(ValueError, msg=name):
                check.check_temporal([a_check(invariants=(), temporal=name)], source)

    def test_rejects_ambiguous_checks(self):
        for bad in (
            {"main": "m", "expect": "violation", "invariants": ["A", "B"]},
            {"main": "m", "expect": "pass"},
            {"main": "m", "expect": "pass", "invariants": ["A"], "temporal": "T"},
            {"main": "m", "expect": "maybe", "invariants": ["A"]},
            {"main": "m", "expect": "pass", "invariants": ["A"], "backend": "apalache"},
            {"main": "m", "expect": "pass", "invariants": ["A"], "steps": 4},
            {"main": "m", "expect": "pass", "invariant": ["A"]},
        ):
            with self.assertRaises(ValueError, msg=str(bad)):
                check.parse_manifest({"models": [{"spec": "s.qnt", "checks": [bad]}]})

    def test_every_model_has_checks(self):
        good = {"main": "m", "expect": "pass", "invariants": ["A"]}
        models = [{"spec": "a.qnt", "checks": [good]}, {"spec": "b.qnt", "checks": [good, good]}]
        self.assertEqual([c.spec for c in check.parse_manifest({"models": models})], ["a.qnt", "b.qnt", "b.qnt"])
        for bad in ([], [{"spec": "a.qnt", "checks": []}], [{"spec": "a.qnt", "checks": [good], "note": "x"}]):
            with self.assertRaises(ValueError, msg=str(bad)):
                check.parse_manifest({"models": bad})


if __name__ == "__main__":
    unittest.main()
