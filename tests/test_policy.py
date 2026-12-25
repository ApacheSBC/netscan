import pytest

from scripts.redact_trivy import redact
from scripts.verify_rejection import verify


def test_rejection_proof():
    report = {"results": [{"test_id": "B301", "issue_severity": "MEDIUM", "issue_confidence": "HIGH"}]}
    assert verify("bandit", 1, report) == 1
    for code in (0, 2):
        with pytest.raises(ValueError):
            verify("bandit", code, report)
    with pytest.raises(ValueError):
        verify("bandit", 1, {"results": []})


def test_redacted_secret_evidence():
    report = {"Results": [{"Secrets": [{"RuleID": "fixture", "Match": "synthetic-only", "Code": {"Lines": []}}]}]}
    assert redact(report)["Results"][0]["Secrets"] == [{"RuleID": "fixture"}]
