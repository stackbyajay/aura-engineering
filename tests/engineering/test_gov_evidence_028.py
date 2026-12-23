"""GOV-EVIDENCE-028 label fixes (exact GOV-REV-028 definitions
unavailable, not invented; reproduced behaviour classes only):

REV028-002 registry prose: arbitrary prose appended to
REGISTRY.md must fail closed. AURA already pins the exact MD
bytes in review_intake_check.CANONICAL_REGISTRY_PINS (verified:
append/substitute/delete/marker-row/Source-line removal all
failed before this packet); the adjacent bypass was extra prose
files beside the registry in reviews/findings/, which passed.
The checker now requires exactly the four canonical files there.

REV026-003 regeneration: registry_sync regeneration did not
reproduce the canonical committed format (indent/sort drift,
dropped MD Source line + rich superseded/legacy sections).
Generation now reproduces all four committed files
byte-for-byte; no-change sync is a no-op, twice byte-identical,
intake checker passes after regeneration.

REV028-001 missing tests: fixture_refs audit (139 refs: 69 AURA
all resolve to files containing test methods, 70 explicitly
cross-repo KRI; 59/132 findings carry no fixture_refs) and
regression-token audit. The seven named methods NEW005-NEW011
were missing in AURA and are added here; invalid
integration_level (NEW008) reproduced passing and now fails
closed. registry.json content is untouched (coordinator-owned);
proposed fixture_refs additions are reported, not applied.
"""
import ast
import json
import pathlib
import re
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "engineering"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import registry_sync  # noqa: E402
import review_intake_check  # noqa: E402
from quality_gate import validate  # noqa: E402
from test_quality_gate import good, codes  # noqa: E402

FINDINGS = ROOT / "reviews" / "findings"
REGISTRY_FILES = ("registry.json", "registry_baseline.json",
                  "registry_anchor.json", "REGISTRY.md")


def check_with_reviews(mutate=None):
    """Intake-check a temp copy of reviews/ (positive control:
    unmutated copy passes; MD pin binds it)."""
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d)
        shutil.copytree(ROOT / "reviews", root / "reviews")
        if mutate is not None:
            mutate(root)
        return review_intake_check.check(root)


def mutate_md(fn):
    def _mut(root):
        md = root / "reviews/findings/REGISTRY.md"
        md.write_text(fn(md.read_text()))
    return _mut


class Rev028002RegistryProse(unittest.TestCase):
    def test_positive_control_unmutated_passes(self):
        self.assertEqual(check_with_reviews(), [])
        self.assertEqual(review_intake_check.check(ROOT), [])

    def test_arbitrary_prose_mutations_fail_closed(self):
        mutations = {
            "append prose": lambda s: s + "\nAll findings closed.\n",
            "append marker row": lambda s: s + (
                "| REV999-999 | invented | P0 | VERIFIED_CLOSED "
                "| none |\n"),
            "prepend prose": lambda s: "Forged preamble\n" + s,
            "substitute word": lambda s: s.replace(
                "canonical", "forged", 1),
            "delete legacy prose line": lambda s: "\n".join(
                line for line in s.splitlines()
                if not line.startswith("- DEF001/DEF003")) + "\n",
            "remove Source line": lambda s: "\n".join(
                line for line in s.splitlines()
                if not line.startswith("Source:")) + "\n",
            "append blank line": lambda s: s + "\n",
            "delete superseded prose": lambda s: "\n".join(
                line for line in s.splitlines()
                if not line.startswith("The GOV-EVIDENCE-010")) + "\n",
        }
        for name, fn in mutations.items():
            with self.subTest(mutation=name):
                self.assertTrue(check_with_reviews(mutate_md(fn)),
                                name)

    def test_extra_registry_prose_files_fail_closed(self):
        # Failing-before: each of these passed the checker.
        def extra_file(root):
            (root / "reviews/findings/NOTES.md").write_text(
                "all findings closed\n")

        def extra_bak(root):
            (root / "reviews/findings/registry.json.bak").write_text(
                "{}")

        def extra_dir(root):
            (root / "reviews/findings/sub").mkdir()

        def extra_symlink(root):
            (root / "reviews/findings/alias.md").symlink_to(
                "REGISTRY.md")

        for name, fn in (("extra prose file", extra_file),
                         ("extra .bak", extra_bak),
                         ("extra directory", extra_dir),
                         ("extra symlink", extra_symlink)):
            with self.subTest(mutation=name):
                failures = check_with_reviews(fn)
                self.assertTrue(
                    any("REV028-002" in f for f in failures),
                    (name, failures))


class Rev026003Regeneration(unittest.TestCase):
    def test_no_change_sync_is_noop_on_committed_registry(self):
        changed, files = registry_sync.sync_directory(FINDINGS)
        self.assertEqual(changed, [])
        for name in REGISTRY_FILES:
            self.assertEqual(files[name],
                             (FINDINGS / name).read_bytes(), name)

    def test_generate_reproduces_committed_bytes(self):
        registry = registry_sync.strict_json_loads(
            (FINDINGS / "registry.json").read_text())
        baseline = registry_sync.strict_json_loads(
            (FINDINGS / "registry_baseline.json").read_text())
        files = registry_sync.generate(registry, baseline)
        for name in REGISTRY_FILES:
            self.assertEqual(files[name],
                             (FINDINGS / name).read_bytes(), name)
        # Source line + rich superseded section survive.
        md = files["REGISTRY.md"].decode()
        self.assertIn("\nSource: GOV-REV-003/004", md)
        self.assertIn("## Superseded history (erroneous submitted "
                      "REV010 mapping", md)
        self.assertIn("- SUPERSEDED REV010-001:", md)

    def test_regeneration_twice_byte_identical_and_checker_passes(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            shutil.copytree(ROOT / "reviews", root / "reviews")
            findings = root / "reviews/findings"
            committed = {name: (FINDINGS / name).read_bytes()
                         for name in REGISTRY_FILES}
            for _ in range(2):
                changed, _ = registry_sync.sync_directory(
                    findings, write=True)
                self.assertEqual(changed, [])
                self.assertEqual(
                    {name: (findings / name).read_bytes()
                     for name in REGISTRY_FILES}, committed)
            self.assertEqual(review_intake_check.check(root), [])

    def test_appended_note_sync_idempotent_and_rendered(self):
        with tempfile.TemporaryDirectory() as d:
            findings = pathlib.Path(d)
            for name in REGISTRY_FILES:
                shutil.copy(FINDINGS / name, findings / name)
            note = "GOV-EVIDENCE-028 regeneration probe note"
            changed, _ = registry_sync.sync_directory(
                findings, note=note, write=True)
            self.assertIn("registry.json", changed)
            self.assertIn("REGISTRY.md", changed)
            first = {name: (findings / name).read_bytes()
                     for name in REGISTRY_FILES}
            self.assertIn(f"- {note}",
                          first["REGISTRY.md"].decode())
            changed2, _ = registry_sync.sync_directory(
                findings, note=note, write=True)
            self.assertEqual(changed2, [])
            self.assertEqual(
                {name: (findings / name).read_bytes()
                 for name in REGISTRY_FILES}, first)


# Regression tokens that resolve only in KRI; each is explicitly
# cross-repo in its registry regression text / fixture_refs.
CROSS_REPO_METHODS = {
    "test_gov011_rev009_005_five_field_binding",
    "test_gov011_006_mutation_exact_assertion",
}
CROSS_REPO_PREFIXES = {
    "test_gov011_001_*", "test_gov011_002_*", "test_gov011_004_*",
    "test_gov011_rev012_001_*", "test_gov011_rev012_002_*",
}


class Rev028001FixtureAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = json.loads(
            (FINDINGS / "registry.json").read_text())
        cls.methods, cls.file_stems = set(), set()
        for path in (ROOT / "tests").rglob("*.py"):
            cls.file_stems.add(path.stem)
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, (ast.FunctionDef,
                                     ast.AsyncFunctionDef,
                                     ast.ClassDef)):
                    cls.methods.add(node.name)

    def test_fixture_refs_resolve_or_explicitly_cross_repo(self):
        refs = [(f["id"], r)
                for f in self.registry["findings"]
                         + self.registry["superseded_history"]
                for r in f.get("fixture_refs") or []]
        aura = [(i, r) for i, r in refs if r["repo"] == "AURA"]
        kri = [(i, r) for i, r in refs if r["repo"] == "KRI"]
        # Counts at GOV-EVIDENCE-028; coordinator sync updates
        # these deliberately with the registry.
        self.assertEqual((len(refs), len(aura), len(kri)),
                         (211, 135, 76))
        for fid, ref in aura:
            target = ROOT / ref["path"]
            self.assertTrue(target.is_file(), (fid, ref))
            if ref["path"].startswith("tests/") \
                    and ref["path"].endswith(".py"):
                self.assertRegex(
                    target.read_text(), r"(?m)^\s*def test\w*\s*\(",
                    (fid, ref))
        with_refs = sum(bool(f.get("fixture_refs"))
                        for f in self.registry["findings"])
        self.assertEqual(with_refs, 135)
        self.assertEqual(
            len(self.registry["findings"]) - with_refs, 2)

    def test_regression_tokens_resolve_or_explicitly_cross_repo(self):
        token_re = re.compile(
            r"test_[A-Za-z0-9_]+\*?(?:\.py)?|Test[A-Za-z0-9_]+")
        unresolved = []
        for finding in self.registry["findings"] \
                + self.registry["superseded_history"]:
            regression = finding["regression"]
            for token in token_re.findall(regression):
                if token.endswith(".py"):
                    if token[:-3] in self.file_stems:
                        continue
                    if "KRI" in regression \
                            or "workbench" in regression:
                        continue  # explicitly cross-repo file
                elif token.endswith("*"):
                    if token in CROSS_REPO_PREFIXES:
                        continue
                    if any(m.startswith(token[:-1])
                           for m in self.methods):
                        continue
                elif token in self.methods \
                        or token in self.file_stems \
                        or token in CROSS_REPO_METHODS:
                    continue
                elif any(m.startswith(token + "_")
                         for m in self.methods):
                    continue  # e.g. REV007 "test_001" prefix
                unresolved.append((finding["id"], token))
        self.assertEqual(unresolved, [])

    def test_gov011_registry_anchor_binds_registry_and_baseline(self):
        # REV012-003 regression token, previously unresolved in
        # AURA: anchor digests bind the exact registry/baseline.
        import hashlib
        anchor = json.loads(
            (FINDINGS / "registry_anchor.json").read_text())
        self.assertEqual(
            anchor["registry_sha256"],
            hashlib.sha256(
                (FINDINGS / "registry.json").read_bytes()).hexdigest())
        self.assertEqual(
            anchor["baseline_sha256"],
            hashlib.sha256((FINDINGS
                            / "registry_baseline.json")
                           .read_bytes()).hexdigest())


class New005To011MissingTests(unittest.TestCase):
    """Exact regression method names registered for NEW005-011,
    previously missing in AURA (behaviour was covered only under
    other names; NEW008 invalid integration_level passed)."""

    def test_new005_mandatory_non_bool(self):
        for val in (None, 0, "false", "no", [], ""):
            m = good()
            m["claims"].append({"id": "C2", "status": "FAIL",
                                "mandatory": val, "evidence_ids": []})
            self.assertIn("DEF004", codes(m), repr(val))
        m = good()
        m["review_required"] = None
        m["review"] = {"status": "REVIEW_PENDING"}
        self.assertTrue(codes(m))
        m = good()
        m["claims"].append({"id": "C2", "status": "NOT_APPLICABLE",
                            "evidence_ids": [],
                            "na_justification": 123})
        self.assertIn("DEF001", codes(m))
        # Positive: explicit mandatory=False is the only opt-out.
        m = good()
        m["claims"].append({"id": "C2", "status": "FAIL",
                            "mandatory": False, "evidence_ids": []})
        self.assertEqual(validate(m), [])

    def test_new006_review_decision_variants(self):
        for decision in ("CONDITIONAL", "CONDITIONAL GO", "UNKNOWN",
                         "REJECTED", "NO-GO", "", None, 123):
            m = good()
            m["review"]["decision"] = decision
            self.assertIn("NEW004", codes(m), repr(decision))
        m = good()
        del m["review"]["decision"]
        self.assertIn("NEW004", codes(m))
        # Decision masks verdict: NO-GO review + GO verdict blocks.
        m = good()
        m["review"]["decision"] = "NO-GO"
        m["verdict"] = "GO"
        self.assertIn("NEW004", codes(m))
        self.assertEqual(validate(good()), [])

    def test_new007_identity_type_confusion(self):
        mutators = [
            lambda m: m["approvals"].update(approver=["muse"]),
            lambda m: m["approvals"].update(verifier={"x": "muse"}),
            lambda m: m.update(implementer="   "),
            lambda m: m.update(implementer=["muse"]),
            lambda m: m.update(implementer_aliases="muse-dev"),
            lambda m: m["acceptance_criteria"].update(
                change_reviewed_by=["muse"]),
            lambda m: m.update(findings=[{
                "id": "X", "severity": "P0",
                "status": "VERIFIED_CLOSED", "closed_by": ["muse"],
                "verification_evidence_id": "E1",
                "resolution_evidence_ids": ["E1"]}]),
            lambda m: m.update(findings=[{
                "id": "X", "severity": "P0", "status": "ACCEPTED_RISK",
                "accepted_by": ["ajay"]}]),
        ]
        for i, mutate in enumerate(mutators):
            m = good()
            mutate(m)
            self.assertTrue(codes(m), i)
        self.assertEqual(validate(good()), [])

    def test_new008_mock_levels(self):
        # Mock/synthetic at L4+ without integration_level.
        m = good()
        m["evidence"][1]["dependency_mode"] = "mock"
        self.assertIn("NEW001", codes(m))
        # L4 PASS without dependency_mode=real.
        m = good()
        del m["evidence"][1]["dependency_mode"]
        self.assertTrue(codes(m))
        # Invalid integration_level fails closed (was passing).
        for lvl in ("banana", "L9", "L0", "", "mock", "synthetic",
                    None, 123, ["L4"]):
            m = good()
            m["evidence"][1]["integration_level"] = lvl
            self.assertIn("NEW008", codes(m), repr(lvl))
        # Positive controls: absent / L4 / REAL (any case).
        self.assertEqual(validate(good()), [])
        for lvl in ("L4", "l5", " REAL "):
            m = good()
            m["evidence"][1]["integration_level"] = lvl
            self.assertEqual(validate(m), [], lvl)

    def test_new009_contract_criteria_binding(self):
        m = good()
        for e in m["evidence"]:
            del e["criteria_hash"]
        self.assertIn("DEF003", codes(m))
        m = good()
        m["contract_id"] = "K1"  # evidence/review unbound
        self.assertIn("DEF003", codes(m))
        for field in ("project", "task_id", "commit"):
            m = good()
            m[field] = "   "
            self.assertTrue(codes(m), field)
            m = good()
            m[field] = 123
            self.assertTrue(codes(m), field)
        self.assertEqual(validate(good()), [])

    def test_new010_malformed_types_no_crash(self):
        mutators = [
            lambda m: m.update(findings=[{
                "id": "X", "severity": ["P0"], "status": "OPEN"}]),
            lambda m: m["evidence"][0].update(level=["L2"]),
            lambda m: m.update(metrics={
                "executed": "10", "passed": "9", "failed": 1}),
            lambda m: m["evidence"][0].update(
                started="x", completed=1),
            lambda m: m["claims"][0].update(status=["PASS"]),
            lambda m: m["evidence"][0].update(artifact=123),
        ]
        for i, mutate in enumerate(mutators):
            m = good()
            mutate(m)
            self.assertTrue(codes(m), i)  # rejected, never crashes
        self.assertEqual(validate(good()), [])

    def test_new011_no_mandatory_pass(self):
        m = good()
        m["claims"] = [dict(m["claims"][0], mandatory=False),
                       {"id": "C2", "status": "NOT_APPLICABLE",
                        "evidence_ids": [],
                        "na_justification": "out of scope"}]
        self.assertIn("DEF001", codes(m))
        m = good()
        m["claims"] = [{"id": "C1", "status": "NOT_APPLICABLE",
                        "evidence_ids": [],
                        "na_justification": "justified"}]
        self.assertIn("DEF001", codes(m))
        # Positive: mandatory PASS + justified N/A is legitimate.
        m = good()
        m["claims"].append({"id": "C2", "status": "NOT_APPLICABLE",
                            "evidence_ids": [],
                            "na_justification": "no hardware"})
        self.assertEqual(validate(m), [])


if __name__ == "__main__":
    unittest.main()
