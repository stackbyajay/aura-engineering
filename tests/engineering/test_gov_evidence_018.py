# Exact findings: REV018-001 REV018-002 REV018-003
"""GOV-EVIDENCE-018 exact REV018 regressions (GOV-REV-018, 77/100).

REV018-001 (P0) review-intake authenticity and canonical
definition substitution: coordinated report+definition+digest
substitution, arbitrary replacement definitions and P0->P1
downgrades were accepted. Fix: canonical pins (score, report
sha256, per-finding severity + definition sha256) in checker
code; unpinned/deleted intakes fail closed.
REV018-002 (P0) mandatory independent-review requirements can be
neutralised: explicitly disabling them was accepted. Fix:
canonical minimum MIR-001..MIR-005 structurally required in
every intake record and in any manifest declaring requirements;
review_required=false (or variants) is a gate violation.
REV018-003 (P1) intake path containment and malformed-record
handling: symlink escapes were accepted, wrong-typed records
crashed the checker. Fix: containment (no symlinks, exact file
set, report.md only), strict JSON, exact keys/types, fail
closed without crashing.
Failing-before evidence: evidence/rev018-failing-before.txt.
Each defect case has a positive control. Registry files are
coordinator-owned and not edited here. REV019 definitions do
not exist yet; nothing here claims REV019 closure.
"""
import hashlib, json, pathlib, shutil, subprocess, sys, tempfile
import unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
import review_intake_check
from review_intake_check import check as intake_check
import quality_gate
from quality_gate import validate
from test_quality_gate import good


def fresh(d):
    p = pathlib.Path(d)
    shutil.copytree(ROOT / "reviews", p / "reviews")
    return p


def load(p, rev="GOV-REV-017"):
    f = p / f"reviews/intake/{rev}/intake.json"
    return f, json.loads(f.read_text())


def save(f, obj):
    f.write_text(json.dumps(obj))


class Rev018001Authenticity(unittest.TestCase):
    def test_positive_control_real_repo_and_copy_pass(self):
        self.assertEqual(intake_check(ROOT), [])
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(intake_check(fresh(d)), [])
        intake = json.loads((ROOT / "reviews/intake/GOV-REV-018"
                             / "intake.json").read_text())
        self.assertEqual(
            [(f["id"], f["severity"]) for f in intake["findings"]],
            [("REV018-001", "P0"), ("REV018-002", "P0"),
             ("REV018-003", "P1")])
        self.assertEqual(intake["score"], 77)

    def test_coordinated_substitution_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            f, intake = load(p)
            report = "# fake\n" + "".join(
                f"- {x['id']} ({x['severity']}): trivial\n"
                for x in intake["findings"])
            (f.parent / "report.md").write_text(report)
            intake["report_sha256"] = hashlib.sha256(
                report.encode()).hexdigest()
            for x in intake["findings"]:
                x["definition"] = "trivial, nothing to fix"
            save(f, intake)
            failures = intake_check(p)
            self.assertTrue(any("REV018-001" in x for x in failures),
                            failures)

    def test_arbitrary_replacement_definition_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            f, intake = load(p)
            intake["findings"][0]["definition"] = \
                "completely different arbitrary definition"
            save(f, intake)
            failures = intake_check(p)
            self.assertTrue(any("REV017-001" in x
                                and "definition" in x
                                for x in failures), failures)

    def test_p0_to_p1_downgrade_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            f, intake = load(p)
            intake["findings"][0]["severity"] = "P1"
            report = (f.parent / "report.md").read_text().replace(
                "REV017-001 (P0)", "REV017-001 (P1)")
            (f.parent / "report.md").write_text(report)
            intake["report_sha256"] = hashlib.sha256(
                report.encode()).hexdigest()
            save(f, intake)
            failures = intake_check(p)
            self.assertTrue(any("REV017-001" in x
                                and "downgrad" in x
                                for x in failures), failures)

    def test_score_substitution_and_deleted_pinned_intake(self):
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            f, intake = load(p)
            intake["score"] = 100
            save(f, intake)
            self.assertTrue(any("pinned score" in x
                                for x in intake_check(p)))
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            shutil.rmtree(p / "reviews/intake/GOV-REV-018")
            self.assertTrue(any("GOV-REV-018" in x
                                and "missing" in x
                                for x in intake_check(p)))

    def test_unpinned_new_intake_fails_closed(self):
        # A fabricated future review cannot authenticate itself;
        # pinning it requires a deliberate checker-code change.
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            rev = p / "reviews/intake/GOV-REV-099"
            rev.mkdir()
            report = "REV099-001 (P0): invented\n"
            (rev / "report.md").write_text(report)
            base = load(p)[1]
            save(rev / "intake.json", {
                "review_id": "GOV-REV-099", "score": 50,
                "report": "report.md",
                "report_sha256": hashlib.sha256(
                    report.encode()).hexdigest(),
                "findings": [{"id": "REV099-001", "severity": "P0",
                              "definition": "invented"}],
                "mandatory_independent_review_requirements":
                    base["mandatory_independent_review_requirements"]})
            failures = intake_check(p)
            self.assertTrue(any("no canonical pin" in x
                                for x in failures), failures)


class Rev018002MandatoryReview(unittest.TestCase):
    def _mutated(self, fn):
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            f, intake = load(p)
            fn(intake)
            save(f, intake)
            return intake_check(p)

    def test_intake_disabling_variants_rejected(self):
        variants = [
            lambda i: i.update(independent_review_required=False),
            lambda i: i.update(
                mandatory_independent_review_requirements=[]),
            lambda i: i.pop(
                "mandatory_independent_review_requirements"),
            lambda i: i["mandatory_independent_review_requirements"]
                .pop(),
            lambda i: i["mandatory_independent_review_requirements"]
                [0].update(enabled=False),
            lambda i: i["mandatory_independent_review_requirements"]
                [0].update(mandatory=False),
            lambda i: i["mandatory_independent_review_requirements"]
                [0].update(enabled="yes"),
            lambda i: i.update(
                mandatory_independent_review_requirements=False),
            lambda i: i.update(
                mandatory_independent_review_requirements=None),
        ]
        for fn in variants:
            failures = self._mutated(fn)
            self.assertTrue(failures, fn)
            self.assertTrue(any("REV018-002" in x for x in failures),
                            failures)

    def test_mandatory_section_stripped_from_report_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            f, intake = load(p)
            report = (f.parent / "report.md").read_text().split(
                "## Mandatory independent-review requirements")[0]
            (f.parent / "report.md").write_text(report)
            intake["report_sha256"] = hashlib.sha256(
                report.encode()).hexdigest()
            save(f, intake)
            self.assertTrue(intake_check(p))

    def test_quality_gate_disabling_rejected(self):
        self.assertEqual(validate(good()), [])  # positive control
        for mutate in (
                lambda m: m.update(review_required=False),
                lambda m: m.update(review_required=None),
                lambda m: m.update(review_required="false"),
                lambda m: m.update(independentReviewRequired=False),
                lambda m: m["review"].update(required=False),
                lambda m: m["approvals"].update(
                    review_required=False),
                lambda m: m.update(
                    mandatory_independent_review_requirements=[]),
                lambda m: m.update(
                    mandatory_independent_review_requirements=False),
        ):
            m = good(); mutate(m)
            codes = {c for c, _ in validate(m)}
            self.assertIn("REV018-002", codes, m)

    def test_quality_gate_canonical_requirements_pass(self):
        m = good()
        m["mandatory_independent_review_requirements"] = [
            {"id": r, "mandatory": True, "enabled": True}
            for r in quality_gate.CANONICAL_MANDATORY_REQUIREMENTS]
        self.assertEqual(validate(m), [])
        # weakened: one requirement disabled / one dropped
        m["mandatory_independent_review_requirements"][0][
            "enabled"] = False
        self.assertIn("REV018-002",
                      {c for c, _ in validate(m)})

    def test_canonical_minimum_in_sync_between_checkers(self):
        self.assertEqual(
            quality_gate.CANONICAL_MANDATORY_REQUIREMENTS,
            review_intake_check.CANONICAL_MANDATORY_REQUIREMENTS)
        self.assertEqual(len(
            review_intake_check.CANONICAL_MANDATORY_REQUIREMENTS), 5)


class Rev018003ContainmentMalformed(unittest.TestCase):
    def test_traversal_and_absolute_report_paths_rejected(self):
        for report in ("../../outside.md", "/etc/passwd",
                       "../GOV-REV-016/report.md", "sub/report.md",
                       "", None, 42):
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                f, intake = load(p)
                intake["report"] = report
                save(f, intake)
                self.assertTrue(any("REV018-003" in x
                                    for x in intake_check(p)),
                                report)

    def test_symlink_escapes_rejected(self):
        # report.md symlink
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            f, _ = load(p)
            outside = p / "outside.md"
            outside.write_text((f.parent / "report.md").read_text())
            (f.parent / "report.md").unlink()
            (f.parent / "report.md").symlink_to(outside)
            self.assertTrue(any("symlink" in x
                                for x in intake_check(p)))
        # intake.json symlink
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            f, _ = load(p)
            outside = p / "outside.json"
            outside.write_text(f.read_text())
            f.unlink(); f.symlink_to(outside)
            self.assertTrue(any("symlink" in x
                                for x in intake_check(p)))
        # whole intake dir symlink
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            src = p / "reviews/intake/GOV-REV-017"
            moved = p / "elsewhere-017"
            shutil.move(str(src), str(moved))
            src.symlink_to(moved, target_is_directory=True)
            self.assertTrue(any("symlink" in x or "escaping" in x
                                for x in intake_check(p)))
        # extra file smuggled into intake dir
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            (p / "reviews/intake/GOV-REV-017/extra.md").write_text("x")
            self.assertTrue(intake_check(p))

    def test_malformed_records_fail_closed_never_crash(self):
        def set_field(key, val):
            return lambda i: i.update({key: val})
        variants = [
            set_field("review_id", 17),
            set_field("review_id", None),
            set_field("score", "eighty"),
            set_field("score", True),
            set_field("score", 101),
            lambda i: i.pop("score"),
            lambda i: i.pop("findings"),
            set_field("findings", {"id": "REV017-001"}),
            set_field("findings", []),
            set_field("findings", ["REV017-001"]),
            lambda i: i["findings"][0].update(id=17001),
            lambda i: i["findings"][0].update(severity="critical"),
            lambda i: i["findings"][0].update(definition=""),
            lambda i: i["findings"][0].update(definition=42),
            lambda i: i["findings"][0].update(extra=True),
            lambda i: i["findings"].append(dict(i["findings"][0])),
            set_field("report_sha256", "xyz"),
            set_field("surprise", True),
        ]
        for fn in variants:
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                f, intake = load(p)
                fn(intake)
                save(f, intake)
                failures = intake_check(p)  # must not raise
                self.assertTrue(failures, fn)

    def test_malformed_json_texts_fail_closed(self):
        for text in ("", "not json {", "[]", "null", "42",
                     '{"review_id": "GOV-REV-017", "score": NaN}'):
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                f, _ = load(p)
                f.write_text(text)
                self.assertTrue(intake_check(p), text)
        # duplicate keys: coordinated severity downgrade via
        # last-wins collapse must be rejected as malformed
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            f, _ = load(p)
            f.write_text(f.read_text().replace(
                '"severity": "P0"',
                '"severity": "P0", "severity": "P1"', 1))
            failures = intake_check(p)
            self.assertTrue(any("duplicate" in x for x in failures),
                            failures)
        # registry malformed: wrong-typed id must not crash
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            regf = p / "reviews/findings/registry.json"
            reg = json.loads(regf.read_text())
            reg["findings"][0]["id"] = 123
            regf.write_text(json.dumps(reg))
            self.assertTrue(intake_check(p))

    def test_cli_exit_codes(self):
        r = subprocess.run(
            [sys.executable,
             str(ROOT / "tools/engineering/review_intake_check.py")],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS", r.stdout)
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            f, intake = load(p)
            intake["findings"][0]["severity"] = "P3"
            save(f, intake)
            r = subprocess.run(
                [sys.executable,
                 str(ROOT / "tools/engineering"
                     / "review_intake_check.py"),
                 "--root", str(p)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("FAIL", r.stdout)


if __name__ == "__main__":
    unittest.main()
