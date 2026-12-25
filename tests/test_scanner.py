"""Contract tests for the scan adapter; no subprocess or network access."""

from unittest.mock import Mock, patch

import nmap
import pytest

from netscan.scanner import ScanError, scan_os, scan_tcp, scan_udp, validate_ports, validate_target


@pytest.mark.parametrize("target", ["192.0.2.1", "localhost -iL input.txt", "127.0.0.1/24", "example.invalid", "::1", "127.0.0.1 127.0.0.2"])
def test_reject_out_of_scope_target(target):
    with patch("netscan.scanner.nmap.PortScanner") as scanner:
        with pytest.raises(ValueError):
            scan_tcp(target, "80")
        scanner.assert_not_called()


@pytest.mark.parametrize("ports", ["", "0", "65536", "80-79", "1-1025", "80 --script x", "80,,443", "1-1024,1025"])
def test_reject_bad_port_selection(ports):
    with patch("netscan.scanner.nmap.PortScanner") as scanner:
        with pytest.raises(ValueError):
            scan_tcp("127.0.0.1", ports)
        scanner.assert_not_called()


def test_normalization():
    assert validate_target("localhost") == "127.0.0.1"
    assert validate_ports("443,80-81,80") == "80,81,443"


class Host(dict):
    def all_protocols(self):
        return [key for key in ("tcp", "udp") if key in self]

    def state(self):
        return "up"


def adapter(host):
    scanner = Mock()
    scanner.all_hosts.return_value = ["127.0.0.1"]
    scanner.scan.return_value = {"nmap": {"scaninfo": {}}}
    scanner.__getitem__ = Mock(return_value=host)
    return scanner


def test_only_open_or_uncertain_rows():
    host = Host(tcp={80: {"state": "open", "name": "http"}, 81: {"state": "closed"},
                     82: {"state": "filtered"}, 83: {"state": "open|filtered"}})
    with patch("netscan.scanner.nmap.PortScanner", return_value=adapter(host)) as constructor:
        result = scan_tcp("localhost", "80-83")
        assert [row["port"] for row in result] == [80, 83]
        constructor.return_value.scan.assert_called_once_with(hosts="127.0.0.1", ports="80,81,82,83", arguments="-sT -sV -n", timeout=180)


def test_os_is_metadata_not_duplicate_ports():
    host = Host(tcp={80: {"state": "open"}}, osmatch=[{"name": "synthetic OS"}])
    with patch("netscan.scanner.nmap.PortScanner", return_value=adapter(host)):
        result = scan_os("127.0.0.1", "80")
    assert result[0]["port"] is None
    assert result[0]["state"] == "observation"
    assert len(result) == 1


def test_udp_uncertainty_preserved():
    host = Host(udp={53: {"state": "open|filtered"}})
    with patch("netscan.scanner.nmap.PortScanner", return_value=adapter(host)):
        assert scan_udp("127.0.0.1", "53")[0]["state"] == "open|filtered"


@pytest.mark.parametrize("error", [nmap.PortScannerError("failed"), nmap.PortScannerTimeout("timeout")])
def test_scan_failure_never_looks_empty(error):
    with patch("netscan.scanner.nmap.PortScanner", side_effect=error):
        with pytest.raises(ScanError):
            scan_tcp("127.0.0.1", "80")


def test_no_host_is_failure():
    scanner = adapter(Host())
    scanner.all_hosts.return_value = []
    with patch("netscan.scanner.nmap.PortScanner", return_value=scanner):
        with pytest.raises(ScanError):
            scan_tcp("127.0.0.1", "80")


def test_partial_scan_error():
    scanner = adapter(Host())
    scanner.scan.return_value = {"nmap": {"scaninfo": {"error": ["failed"]}}}
    with patch("netscan.scanner.nmap.PortScanner", return_value=scanner):
        with pytest.raises(ScanError):
            scan_tcp("127.0.0.1", "80")
