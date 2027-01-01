#!/usr/bin/env python3
"""Check the deployment CLI against a native Full or Full + PII executable."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class DeploymentReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        state = Path(cls.temporary.name)
        for profile in ("model-gateway", "multi-agent-workflow", "device-assistant"):
            (state / profile).mkdir(mode=0o700)
            (state / profile / "audit").mkdir(mode=0o700)
        jwks = state / "test.json"
        jwks.write_text(json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
            "use": "sig", "kid": "test", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}))
        cls.env = dict(os.environ, AISP_EXAMPLE_STATE_DIR=str(state),
                       AISP_EXAMPLE_JWKS_FILE=str(jwks), AISP_EXAMPLE_VECTOR_KEY="ab" * 32,
                       AISP_EXAMPLE_ISSUER="https://id.example.invalid")
        with BINARY.open("rb") as stream:
            cls.digest = hashlib.file_digest(stream, "sha256").hexdigest()
        cls.model = (ROOT / "examples/profiles/model-gateway.yaml").read_text()
        cls.full = (ROOT / "examples/profiles/multi-agent-workflow.yaml").read_text()

    def invoke(self, expected, *args):
        result = subprocess.run([BINARY, *args], capture_output=True, text=True,
                                env=self.env, timeout=120)
        self.assertEqual(result.returncode, expected, result.stderr)
        return result.stdout

    def report(self, config, expected=0, baseline=True):
        flags = ["--security-baseline", "production"] if baseline else []
        raw = self.invoke(expected, "--config", config, "--validate-only", "--security-report", *flags)
        for private in ("private-marker", "https://id.example.invalid", "127.0.0.1", self.temporary.name,
                        self.env["AISP_EXAMPLE_VECTOR_KEY"], "invoke-model"):
            self.assertNotIn(private, raw)
        data = json.loads(raw)
        self.assertEqual(data["schemaVersion"], 1)
        self.assertEqual(data["binarySha256"], self.digest)
        self.assertIs(data["compiled"]["pii"], PII)
        return data

    def test_compatibility(self):
        self.invoke(2, "--security-report")
        self.invoke(2, "--security-baseline", "production")
        self.invoke(2, "--validate-only", "--security-baseline", "other")
        self.assertEqual(self.invoke(0, "--config", self.model, "--validate-only"),
                         "Configuration is valid!\n")

    def test_inline_and_attached_auth(self):
        data = self.report(self.full)
        self.assertTrue(data["baselineSatisfied"])
        system = data["systems"][0]
        self.assertEqual(system["strictJwt"], dict.fromkeys(("llm", "rag", "mcp", "a2a"), True))
        self.assertEqual(system["verification"], "unverified")
        self.assertEqual(data, self.report(self.full))
        without_target = self.full.split("\npolicies:\n")[0]
        changed = self.report(without_target, 1)["systems"][0]
        self.assertIs(changed["strictJwt"]["a2a"], False)
        self.assertTrue(any(c["id"] == "B03" and c["status"] == "fail" for c in changed["checks"]))

    def test_report_only_and_baseline(self):
        # Audit mode cannot be combined with Required Audit or data egress.
        config = (self.model[:self.model.index("      requiredAudit:")]
                  + self.model[self.model.index("      policies:"):self.model.index("      dataEgress:")]
                  + self.model[self.model.index("    llm:"):]).replace("mode: enforce", "mode: audit")
        self.assertFalse(self.report(config, baseline=False)["baselineSatisfied"])
        checks = self.report(config, 1)["systems"][0]["checks"]
        statuses = {c["id"]: c["status"] for c in checks}
        self.assertEqual(statuses["B02"], "fail")
        self.assertEqual(statuses["B07"], "not_applicable")
        self.assertEqual(statuses["B09"], "warning")
        self.assertTrue(self.report(self.model)["baselineSatisfied"])

    def test_policy_semantics_and_legacy_validation(self):
        config = self.model.replace("resourceId: local-model",
                                    "resourceId: local-model\n          resourceType: tool")
        self.assertEqual(self.invoke(0, "--config", config, "--validate-only"),
                         "Configuration is valid!\n")
        data = self.report(config, 1)
        controls = data["systems"][0]["controls"]
        self.assertEqual(controls["missingPolicy"], ["modelInvoke"])
        self.assertEqual(controls["policyConflicts"], [
            {"source": "static", "index": 0, "action": "modelInvoke", "reason": "resourceType"}])
        self.assertEqual(self.report(config, baseline=False)["systems"], data["systems"])
        self.assertFalse(data["baselineSatisfied"])

    def test_attribute_review_is_redacted_and_opt_in(self):
        config = self.model.replace("tenantId: tenant-a", "tenantId: '  '")
        self.assertEqual(self.invoke(0, "--config", config, "--validate-only"),
                         "Configuration is valid!\n")
        data = self.report(config, 1)
        review = data["systems"][0]["controls"]["attributeReview"]
        self.assertEqual(review["errors"], [
            {"source": "static", "index": 0, "reason": "emptyAttribute", "field": "tenantId"}])
        self.assertEqual(review["dynamicSource"], "disabled")
        self.assertFalse(self.report(config, baseline=False)["baselineSatisfied"])

    def test_policy_snapshot_and_offline_diff(self):
        def diff(before, after, expected=0):
            paths = [Path(self.temporary.name) / name for name in ('before.json', 'after.json')]
            for path, report in zip(paths, (before, after)):
                path.write_text(json.dumps(report))
            result = subprocess.run([sys.executable, ROOT / 'scripts/security_policy_diff.py', *paths],
                                    text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertNotIn('private-marker', result.stdout + result.stderr)
            return json.loads(result.stdout) if expected == 0 else None

        before = self.report(self.model)
        formatted = self.report('# comment\n' + self.model)
        delta = diff(before, formatted)
        self.assertTrue(delta['configChanged'])
        self.assertEqual(delta['changes'], [])
        after = self.report(self.model.replace('resourceId: local-model', 'resourceId: private-marker'))
        change, = diff(before, after)['changes']
        self.assertNotEqual(change['before'], change['after'])
        position, = change['rulePositions']
        self.assertEqual((position['source'], position['index']), ('static', 0))
        self.assertNotEqual(position['before'], position['after'])
        rule, = after['systems'][0]['controls']['policySnapshot']['rules']
        self.assertEqual(rule['compatibleActions'], ['modelInvoke'])
        self.assertEqual(rule['actionType'], 'modelInvoke')
        self.assertEqual(rule['sha256'], position['after']['sha256'])
        self.assertEqual(position['after']['effect'], 'allow')
        after['systems'].append(after['systems'][0])
        diff(before, after, 1)
        del before['systems'][0]['controls']['policySnapshot']
        diff(before, formatted, 1)

    def test_policy_review_is_advisory_and_redacted(self):
        extra = """        - id: private-marker
          actionType: modelInvoke
          effect: deny
          enabled: true
"""
        report = self.report(self.model.replace('      dataEgress:', extra + '      dataEgress:'))
        self.assertTrue(report['baselineSatisfied'])
        review = report['systems'][0]['controls']['attributeReview']
        self.assertIn({'source': 'static', 'index': 0, 'reason': 'coveredByDeny', 'relatedIndex': 1},
                      review['warnings'])

    def test_invalid_or_unscoped(self):
        self.assertFalse(self.report("aiSystems: [private-marker", 1)["configurationValid"])
        self.assertFalse(self.report("{}", 1)["baselineSatisfied"])

    def test_output_control_is_opt_in_and_patterns_are_private(self):
        declaration = {"modelResponse": {"defaultClassification": "public", "maxClassification": "internal",
                       "rules": [{"pattern": "private-marker", "classification": "restricted"}]}}
        config = self.model.replace("mode: enforce", "mode: enforce\n      outputControl: " + json.dumps(declaration))
        controls = self.report(config)["systems"][0]["controls"]
        self.assertEqual(controls["outputControl"], {"modelResponse": True, "agentArtifact": False, "toolResult": False})
        for bad in (config.replace("private-marker", "["), config.replace("modelResponse", "toolResult")):
            self.invoke(1, "--config", bad, "--validate-only")

    def test_device_content_controls(self):
        if not PII:
            self.skipTest("device assistant requires security-pii")
        example = (ROOT / "examples/profiles/device-assistant.yaml").read_text()
        enabled = example.replace("mcpTools: false", "mcpTools: true").replace(
            "instructionGuard: false", "instructionGuard: true")
        self.assertIn("mcpTools: true", enabled)
        self.assertIn("instructionGuard: true", enabled)
        for config in (example, enabled):
            self.invoke(0, "--config", config, "--validate-only")
        self.invoke(1, "--config", enabled.replace("backend: native", "backend: presidio"),
                    "--validate-only")

    def test_optional_pii(self):
        config = self.model.replace("mode: enforce", "mode: enforce\n      pii: {mode: enforce}")
        data = self.report(config, 0 if PII else 1)
        if PII:
            self.assertTrue(data["systems"][0]["controls"]["pii"]["active"])
        else:
            self.assertFalse(data["configurationValid"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--pii", action="store_true")
    options = parser.parse_args()
    BINARY, PII = options.binary.resolve(), options.pii
    unittest.main(argv=[__file__])
