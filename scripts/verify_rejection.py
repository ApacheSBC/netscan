"""Require expected structured detections, not an arbitrary failure."""
import json
import sys
from pathlib import Path


def verify(scanner, code, report):
    if code != 1:
        raise ValueError(f"{scanner}: expected rejection exit 1, got {code}")
    if scanner == "bandit":
        findings = [item for item in report["results"]
                    if item.get("test_id") == "B301"
                    and item.get("issue_severity") in {"MEDIUM", "HIGH"}
                    and item.get("issue_confidence") in {"MEDIUM", "HIGH"}]
    elif scanner == "pip-audit":
        findings = [v for dep in report["dependencies"]
                    if dep.get("name", "").lower() == "urllib3"
                    for v in dep.get("vulns", [])]
    else:
        raise ValueError("unknown scanner")
    if not findings:
        raise ValueError(f"{scanner}: expected structured findings missing")
    return len(findings)


if __name__ == "__main__":
    tool, code, path = sys.argv[1:]
    try:
        count = verify(tool, int(code), json.loads(Path(path).read_text()))
    except (ValueError, KeyError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
    print(f"{tool}: confirmed rejection ({count} qualifying findings)")
