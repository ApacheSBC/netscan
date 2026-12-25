"""Keep secret finding identifiers and locations without matched code or secret values."""
import json
import sys
from pathlib import Path


def redact(report):
    for result in report.get("Results", []):
        if "Secrets" in result:
            result["Secrets"] = [
                {key: secret[key] for key in ("RuleID", "Category", "Severity", "Title", "StartLine", "EndLine")
                 if key in secret}
                for secret in result["Secrets"] or []
            ]
    return report


if __name__ == "__main__":
    source, destination = map(Path, sys.argv[1:])
    report = redact(json.loads(source.read_text()))
    destination.write_text(json.dumps(report, indent=2) + "\n")
