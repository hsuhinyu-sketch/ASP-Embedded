import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("security_evidence", ROOT / "scripts/security_evidence.py")
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)


class Evidence(unittest.TestCase):
    def setUp(self):
        self.binary = Path(__file__)
        digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        checks = [{"id": f"B{i:02}", "status": "pass", "required": i <= 8} for i in range(1, 13)]
        self.deployment = {"binarySha256": digest, "configurationValid": True, "baselineSatisfied": True,
                           "baseline": "production", "schemaVersion": 1, "compiled": {"llm": True},
                           "configSha256": "b" * 64, "checks": checks[:1],
                           "systems": [{"scope": "demo", "checks": checks[1:], "strictJwt": {"llm": True},
                           "controls": {"pii": {"active": False}, "missingAudit": [], "auditJournal": True,
                                        "toolArguments": False, "toolApproval": False,
                                        "a2aTaskStorage": None, "eventRecovery": False},
                           "content": {"modelGuards": [{"request": True, "response": False, "sse": False}]}}]}
        clock = {"wallNs": 1, "monotonicNs": 1}
        self.report = {"successful": True, "profile": "routing", "binarySha256": digest,
                       "clockStart": clock, "clockEnd": clock, "roundsRequested": 1,
                       "rounds": [{"clockStart": clock, "clockEnd": clock, "round": 1,
                                   "errors": [], "successful": True, "exitCode": 0,
                                   "acceptance": {"successful": True, "testsRun": evidence.PROFILES["routing"][1],
                                                  "errors": [], "failures": [], "skipped": []}}]}
        self.manifest = {"gitRevision": "a" * 40, "buildInfo": {"git_revision": "a" * 40},
                         "files": {"ai-security-platform": digest}, "features": ["gateway-full"],
                         "profile": "full", "version": "v1.0.0"}

    def combine(self, required=("routing",)):
        return evidence.summarize(self.binary, self.deployment, [self.report], required, self.manifest)

    def test_fixtures_cannot_certify_deployment(self):
        result = self.combine()
        self.assertTrue(result["successful"])
        self.assertEqual(result["deployment"]["systems"][0]["verification"], "unverified")
        self.assertEqual(result["release"]["gitRevision"], "a" * 40)
        self.assertNotIn("acceptance", str(result))
        coverage = result["deployment"]["systems"][0]["coverage"]
        self.assertEqual(coverage["modelRequestPii"], "optional")
        self.assertEqual(coverage["modelRequestGuard"], "configured")
        self.assertEqual(coverage["toolApproval"], "not_applicable")
        self.assertEqual(result["scenarioMatrix"]["ragToTool"]["status"], "unverified")

    def test_lineage_and_native_pii_require_their_own_profiles(self):
        for profile, field in (("data-flow", "contextLineage"), ("pii-native", "nativeModelRequestPii"),
                               ("output-control", "outputDelivery")):
            with self.subTest(profile=profile):
                self.report["profile"] = profile
                self.report["rounds"][0]["acceptance"]["testsRun"] = evidence.PROFILES[profile][1]
                result = self.combine((profile,))
                self.assertTrue(result["successful"])
                matrix = result["scenarioMatrix"]
                self.assertEqual(matrix[field], {"profile": profile, "status": "passed"})
                self.assertEqual(matrix["modelRequestPii"]["status"], "unverified")
                self.assertEqual(matrix["ragToModel"]["status"], "unverified")

    def test_policy_coverage_stays_separate_from_fixture_results(self):
        controls = self.deployment["systems"][0]["controls"]
        self.assertIsNone(self.combine()["deployment"]["systems"][0]["policyCoverage"])
        controls["policyCoverage"] = [{"action": "modelInvoke", "denyRules": 1}]
        controls["policyConflicts"] = []
        system = self.combine()["deployment"]["systems"][0]
        self.assertEqual(system["policyCoverage"], controls["policyCoverage"])
        self.assertEqual(system["policyConflicts"], [])

    def test_attribute_findings_are_preserved_and_errors_prevent_success(self):
        controls = self.deployment["systems"][0]["controls"]
        self.assertIsNone(self.combine()["deployment"]["systems"][0]["attributeReview"])
        review = {"dynamicSource": "local", "errors": [],
                  "warnings": [{"source": "static", "index": 2, "reason": "denyOverridesAllow",
                                "relatedIndex": 0}]}
        controls["attributeReview"] = review
        self.assertTrue(self.combine()["successful"])
        review["errors"].append({"index": 0, "source": "static", "reason": "emptyId"})
        result = self.combine()
        self.assertFalse(result["successful"])
        self.assertEqual(result["deployment"]["systems"][0]["attributeReview"], review)

    def test_consistency_requires_observed_counts_in_every_round(self):
        profile = "execution-consistency"
        self.report["profile"] = profile
        data = self.report["rounds"][0]["acceptance"]
        data["testsRun"] = evidence.PROFILES[profile][1]
        self.assertFalse(self.combine((profile,))["successful"])
        data["executionMetrics"] = {"failoverCalls": 3, "fanoutCalls": 3, "budgetAllows": 6,
                                    "attemptDenials": 2, "logicalOperations": 4, "remainingReads": 1}
        result = self.combine((profile,))
        self.assertTrue(result["successful"])
        self.assertEqual(result["scenarioMatrix"]["failoverAndFanout"]["status"], "passed")
        self.assertEqual(result["scenarioMatrix"]["workflowRestart"]["status"], "unverified")
        self.report["roundsRequested"] = 2
        other = dict(data, executionMetrics=dict(data["executionMetrics"]))
        self.report["rounds"].append(dict(self.report["rounds"][0], round=2, acceptance=other))
        self.assertTrue(self.combine((profile,))["successful"])
        for key, value in [("attemptDenials", 1), ("remainingReads", True), ("budgetAllows", 5)]:
            with self.subTest(key=key):
                other["executionMetrics"] = dict(data["executionMetrics"], **{key: value})
                self.assertFalse(self.combine((profile,))["successful"])

    def test_missing_or_incomplete_is_never_passed(self):
        result = self.combine(("workflow",))
        self.assertFalse(result["successful"])
        self.assertEqual(result["fixtureResults"]["workflow"]["status"], "unverified")
        self.report["rounds"][0]["acceptance"]["skipped"] = ["test"]
        self.assertFalse(self.combine()["successful"])
        self.report["rounds"] = []
        self.assertFalse(self.combine()["successful"])

    def test_inconsistent_or_mixed_identity_is_rejected(self):
        for source, key in [(self.deployment, "binarySha256"), (self.report, "binarySha256"),
                            (self.manifest["files"], "ai-security-platform"), (self.manifest, "gitRevision")]:
            with self.subTest(key=key):
                original = source[key]
                source[key] = "f" * 64
                with self.assertRaises(ValueError):
                    self.combine()
                source[key] = original

    def test_rule_and_round_completeness(self):
        self.deployment["systems"][0]["checks"][0]["status"] = "unknown"
        self.assertFalse(self.combine()["successful"])
        self.deployment["systems"][0]["checks"].pop()
        with self.assertRaises(ValueError):
            self.combine()

    def test_report_only_does_not_certify_production(self):
        self.deployment["baseline"] = None
        self.assertFalse(self.combine()["successful"])
        with self.assertRaises(ValueError):
            evidence.summarize(self.binary, self.deployment, [self.report, self.report], [])
