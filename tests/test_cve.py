"""NVD responses are stubbed; no request is sent to the Internet."""

from unittest.mock import Mock, patch

import pytest
import requests

from netscan.cve import LookupError, enrich_results, lookup_cves


def test_keyword_query_uses_fixed_endpoint_no_redirect():
    response = Mock(status_code=200)
    response.json.return_value = {"vulnerabilities": [{"cve": {
        "id": "synthetic-candidate", "descriptions": [{"lang": "en", "value": "Fixture only"}]
    }}]}
    with patch("netscan.cve.requests.get", return_value=response) as get:
        assert lookup_cves("Synthetic HTTP")[0]["cve_id"] == "synthetic-candidate"
    get.assert_called_once_with("https://services.nvd.nist.gov/rest/json/cves/2.0",
                                params={"keywordSearch": "Synthetic HTTP", "resultsPerPage": 3},
                                timeout=10, allow_redirects=False)


@pytest.mark.parametrize("status", [302, 429, 500])
def test_non_success_status_not_empty_success(status):
    with patch("netscan.cve.requests.get", return_value=Mock(status_code=status)):
        with pytest.raises(LookupError):
            lookup_cves("fixture")


def test_bad_response_not_empty_success():
    response = Mock(status_code=200)
    response.json.return_value = {"unexpected": True}
    with patch("netscan.cve.requests.get", return_value=response):
        with pytest.raises(LookupError):
            lookup_cves("fixture")


def test_network_error():
    with patch("netscan.cve.requests.get", side_effect=requests.Timeout):
        with pytest.raises(LookupError):
            lookup_cves("fixture")


def test_cache_pacing_and_uncertainty():
    rows = [{"state": "open", "product_version": "Synthetic A"},
            {"state": "open", "product_version": "Synthetic A"},
            {"state": "open", "product_version": "Synthetic B"},
            {"state": "open|filtered", "service": "ignored"}]
    with patch("netscan.cve.lookup_cves", side_effect=[[], LookupError("fixture")]) as lookup:
        with patch("netscan.cve.time.sleep") as sleep:
            output = enrich_results(rows)
    assert lookup.call_count == 2
    sleep.assert_called_once_with(6.0)
    assert [row["cve_status"] for row in output] == [
        "no keyword matches", "no keyword matches", "lookup failed", "not applicable"
    ]
    assert "cves" not in rows[0]
