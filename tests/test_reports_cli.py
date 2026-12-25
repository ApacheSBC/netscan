"""Offline demo and report/exit-status regression tests."""

import json
from unittest.mock import patch

import pytest

from netscan.cli import main
from netscan.report import generate_reports, save_json
from netscan.scanner import ScanError


def test_demo_offline_and_labelled(tmp_path):
    with patch("netscan.cli.scan_tcp") as scan, patch("netscan.cve.requests.get") as api:
        assert main(["--demo", "--output", str(tmp_path)]) == 0
        scan.assert_not_called()
        api.assert_not_called()
    report = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert len(report) == 3
    assert all(item["source"] == "synthetic" for item in report)
    html = next(tmp_path.glob("*.html")).read_text()
    assert "SYNTHETIC DEMO" in html
    assert "unverified" in html
    assert "Info: 1" in html


@pytest.mark.parametrize("args", [["--demo", "--cve"], ["--demo", "127.0.0.1"], ["192.0.2.1"], []])
def test_reject_ambiguous_or_external_cli(args):
    with patch("netscan.cli.scan_tcp") as scan:
        with pytest.raises(SystemExit) as exc:
            main(args)
        assert exc.value.code == 2
        scan.assert_not_called()


def test_failed_scan_propagates(tmp_path):
    with patch("netscan.cli.scan_tcp", side_effect=ScanError("fixture")):
        assert main(["localhost", "--output", str(tmp_path)]) == 1
    assert not list(tmp_path.iterdir())


def test_cve_failure_partial_report_nonzero(tmp_path):
    with patch("netscan.cli.scan_tcp", return_value=[{"host": "127.0.0.1", "port": 22, "state": "open"}]):
        with patch("netscan.cli.enrich_results", return_value=[{"state": "open", "risk_level": "Medium", "cve_status": "lookup failed"}]):
            assert main(["localhost", "--cve", "--output", str(tmp_path)]) == 2
    assert "lookup failed" in next(tmp_path.glob("*.json")).read_text()


def test_report_escapes_untrusted_data(tmp_path):
    result = [{"host": "<script>alert(1)</script>", "port": 80, "risk_level": "High",
               "service": "<b>fixture</b>"}]
    paths = generate_reports(result, {"counts": {"High": 1}}, "<target>", str(tmp_path))
    from pathlib import Path
    html = Path(paths["html"]).read_text()
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "&lt;target&gt;" in html


def test_report_never_overwrites(tmp_path):
    path = tmp_path / "report.json"
    save_json([], str(path))
    with pytest.raises(FileExistsError):
        save_json([{"other": "data"}], str(path))


def test_report_write_failure_nonzero(tmp_path):
    path = tmp_path / "not-a-directory"
    path.write_text("fixture")
    assert main(["--demo", "--output", str(path)]) == 1
