#!/usr/bin/env python3
"""Combine a deployment check and named TCP fixture results for one binary."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "protocol"))
from run_full_tcp import PROFILES, check_round, clock_error


def load(path):
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise ValueError("expected JSON object")
    return data


def check_rules(checks, numbers):
    expected = {f"B{i:02}" for i in numbers}
    if len(checks) != len(expected) or {c["id"] for c in checks} != expected:
        raise ValueError("incomplete baseline rule set")
    passed = True
    for c in checks:
        required = int(c["id"][1:]) <= 8
        if c["required"] is not required:
            raise ValueError("invalid check severity")
        if required and c["status"] != "pass" and not (
                c["id"] == "B07" and c["status"] == "not_applicable"):
            passed = False
    return passed


def fixture(report, digest):
    name = report["profile"]
    if name not in PROFILES or report["binarySha256"] != digest:
        raise ValueError("unknown fixture or binary digest mismatch")
    rounds = report["rounds"]
    ok = (report.get("successful") is True and bool(rounds)
          and len(rounds) == report["roundsRequested"]
          and clock_error(report["clockStart"], report["clockEnd"]) is None)
    metrics = []
    for number, item in enumerate(rounds, 1):
        data = item["acceptance"]
        if data.get("binarySha256", digest) != digest:
            raise ValueError("nested binary digest mismatch")
        ok = ok and item["round"] == number and item["successful"] is True and item["errors"] == [] and not check_round(
            data, item["exitCode"], item["clockStart"], item["clockEnd"], PROFILES[name][1])
        if name == "execution-consistency":
            # Each pair runs once with two available attempts and once with only one.
            expected = {"failoverCalls": 3, "fanoutCalls": 3, "budgetAllows": 6,
                        "attemptDenials": 2, "logicalOperations": 4, "remainingReads": 1}
            observed = data.get("executionMetrics")
            ok = ok and isinstance(observed, dict) and all(
                type(observed.get(k)) is int and observed[k] == v for k, v in expected.items())
        metrics.append({key: {k: v for k, v in data[key].items() if type(v) in (int, float)}
                        for key in ("detectionMetrics", "executionMetrics") if isinstance(data.get(key), dict)})
    return {"status": "passed" if ok else "failed", "rounds": len(rounds),
            "testsPerRound": PROFILES[name][1], "network": report.get("networkMode"),
            "metrics": metrics}


# These mappings describe fixture scope, not proof of production configuration.
SCENARIOS = {
    "modelRouting": "routing", "modelStreaming": "full", "toolCall": "full",
    "sampling": "sampling", "agentLifecycle": "a2a", "retrieval": "rag",
    "ragToModel": "rag-llm", "ragToTool": "workflow", "ragToAgent": "workflow",
    "requiredAudit": "audit", "configurationReload": "config-reload",
    "failoverAndFanout": "execution-consistency", "agentEventRecovery": "a2a-durable",
    "workflowRestart": "workflow-durable", "policyReload": "policy-reload",
    "responseGuards": "security-content", "modelRequestPii": "pii",
    "outputDelivery": "output-control", "contextLineage": "data-flow", "nativeModelRequestPii": "pii-native",
}


def coverage(system, compiled):
    protocols = system["strictJwt"]
    controls = system["controls"]
    content = system["content"]
    guards = content.get("modelGuards", [])

    def state(protocol, configured, feature=None):
        if protocol not in protocols:
            return "not_applicable"
        if configured is None:
            return "unknown"
        if configured:
            return "configured"
        return "optional" if feature and not compiled.get(feature) else "not_configured"

    def model_guard(field):
        values = [g[field] for g in guards]
        if values and any(values) and not all(values):
            return "partial"
        return state("llm", all(values) if values else None)

    output = controls.get("outputControl") or {}
    return {
        "modelOutputClassification": state("llm", output.get("modelResponse", False) if "outputControl" in controls else None),
        "toolOutputClassification": state("mcp", output.get("toolResult", False) if "outputControl" in controls else None),
        "artifactClassification": state("a2a", output.get("agentArtifact", False) if "outputControl" in controls else None),
        "modelRequestPii": state("llm", controls["pii"]["active"], "pii"),
        "modelRequestGuard": model_guard("request"),
        "modelResponseGuard": model_guard("response"),
        "streamResponseGuard": model_guard("sse"),
        "retrievalContextGuard": state("rag", content.get("contextGuard") is not None),
        "ingestionAudit": state("rag", "knowledgeIngest" not in controls["missingAudit"]
                                and controls["auditJournal"]),
        "toolArgumentRules": state("mcp", controls["toolArguments"]),
        "toolApproval": state("mcp", controls["toolApproval"]),
        "toolInlineGuards": state("mcp", content.get("mcpInlineGuardrails")),
        "agentTaskStorage": state("a2a", controls["a2aTaskStorage"] is not None),
        "agentEventRecovery": state("a2a", controls["eventRecovery"]),
    }


def summarize(binary, deployment, reports, required, manifest=None):
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if deployment["schemaVersion"] != 1 or deployment["binarySha256"] != digest:
        raise ValueError("deployment schema or binary digest mismatch")
    release = None
    if manifest is not None:
        if (manifest["files"]["ai-security-platform"] != digest
                or manifest["gitRevision"] != manifest["buildInfo"]["git_revision"]
                or not re.fullmatch("[0-9a-f]{40}", manifest["gitRevision"])):
            raise ValueError("manifest identity mismatch")
        release = {k: manifest[k] for k in ("gitRevision", "features", "profile", "version")}
    if deployment["configurationValid"] is True and not re.fullmatch("[0-9a-f]{64}", deployment["configSha256"]):
        raise ValueError("missing configuration source digest")
    baseline = (deployment["configurationValid"] is True and deployment["baseline"] == "production"
                and deployment["baselineSatisfied"] is True and bool(deployment["systems"])
                and check_rules(deployment["checks"], [1])
                and all(check_rules(s["checks"], range(2, 13))
                        and not s["controls"].get("policyConflicts")
                        and not s["controls"].get("missingPolicy")
                        and s["controls"].get("attributeReview", {"errors": []})["errors"] == []
                        for s in deployment["systems"]))
    fixtures = {}
    for report in reports:
        name = report["profile"]
        if name in fixtures:
            raise ValueError("duplicate fixture, use the runner's --rounds")
        fixtures[name] = fixture(report, digest)
    for name in required:
        fixtures.setdefault(name, {"status": "unverified"})
    return {
        "schemaVersion": 1, "binarySha256": digest, "release": release,
        "compiled": deployment["compiled"], "configSha256": deployment.get("configSha256"),
        "deployment": {"passed": baseline, "systems": [
            {"scope": s["scope"], "checks": s["checks"], "verification": "unverified",
             "coverage": coverage(s, deployment["compiled"]),
             "attributeReview": s["controls"].get("attributeReview"),
             "policyCoverage": s["controls"].get("policyCoverage"),
             "policySnapshot": s["controls"].get("policySnapshot"),
             "policyConflicts": s["controls"].get("policyConflicts")}
            for s in deployment["systems"]]},
        "scenarioMatrix": {key: {"profile": name, "status": fixtures.get(name, {}).get("status", "unverified")}
                           for key, name in SCENARIOS.items()},
        "fixtureResults": fixtures, "requiredProfiles": sorted(set(required)),
        "successful": baseline and bool(fixtures) and all(f["status"] == "passed" for f in fixtures.values()),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--deployment", required=True, type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--tcp", action="append", default=[], type=Path)
    parser.add_argument("--require", action="append", default=[], choices=PROFILES)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = summarize(args.binary, load(args.deployment), [load(p) for p in args.tcp],
                           args.require, load(args.manifest) if args.manifest else None)
        with args.out.open("x") as out:
            json.dump(result, out, indent=2, sort_keys=True)
            out.write("\n")
        return 0 if result["successful"] else 1
    except (OSError, KeyError, TypeError, ValueError, AttributeError, IndexError) as error:
        print(f"Cannot combine evidence ({type(error).__name__}). Check inputs and output path.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
