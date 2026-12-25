"""Bounded, single-loopback-host scanning for the portfolio lab."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List

import nmap

MAX_PORTS = 1024
SCAN_TIMEOUT_SECONDS = 180


class ScanError(RuntimeError):
    """The scan did not complete successfully; no empty-success fallback."""


def validate_target(target: str) -> str:
    """Accept only a single literal IPv4 loopback address (or localhost)."""
    if target == "localhost":
        return "127.0.0.1"
    try:
        address = ipaddress.IPv4Address(target)
    except ValueError as exc:
        raise ValueError("use one IPv4 loopback address or localhost") from exc
    if not address.is_loopback:
        raise ValueError("this portfolio lab only scans IPv4 loopback addresses")
    return str(address)


def validate_ports(ports: str) -> str:
    """Validate a numeric port list/range and limit the number of unique ports."""
    if not ports or not re.fullmatch(r"[0-9,-]{1,8192}", ports):
        raise ValueError("ports must be numeric comma-separated values or ranges")
    selected = set()
    for part in ports.split(","):
        if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", part):
            raise ValueError("invalid port or range")
        bounds = [int(value) for value in part.split("-")]
        first, last = bounds[0], bounds[-1]
        if not 1 <= first <= last <= 65535 or last - first + 1 > MAX_PORTS:
            raise ValueError("invalid or oversized port range")
        selected.update(range(first, last + 1))
        if len(selected) > MAX_PORTS:
            raise ValueError(f"select at most {MAX_PORTS} unique ports")
    return ",".join(str(port) for port in sorted(selected))


def _format_results(scanner: nmap.PortScanner) -> List[Dict[str, Any]]:
    """Include confirmed open ports and explicitly uncertain open|filtered rows."""
    results = []
    for host in scanner.all_hosts():
        for protocol in scanner[host].all_protocols():
            for port, service in sorted(scanner[host][protocol].items()):
                state = service.get("state", "unknown")
                if state not in {"open", "open|filtered"}:
                    continue
                product_version = " ".join(
                    value for value in (service.get("product", ""), service.get("version", "")) if value
                )
                results.append({
                    "host": host,
                    "state": state,
                    "protocol": protocol,
                    "port": port,
                    "service": service.get("name", ""),
                    "product_version": product_version,
                })
    return results


def _scan(target: str, arguments: str, ports: str | None = None) -> nmap.PortScanner:
    target = validate_target(target)
    if ports is not None:
        ports = validate_ports(ports)
    try:
        scanner = nmap.PortScanner()
        data = scanner.scan(hosts=target, ports=ports, arguments=arguments, timeout=SCAN_TIMEOUT_SECONDS)
    except (nmap.PortScannerError, nmap.PortScannerTimeout, OSError) as exc:
        raise ScanError("Nmap failed or timed out; check installation and permissions") from exc
    # Require the requested host in a successful response; no host is not proof of no exposure.
    if data.get("nmap", {}).get("scaninfo", {}).get("error"):
        raise ScanError("Nmap reported an incomplete scan")
    if target not in scanner.all_hosts() or scanner[target].state() != "up":
        raise ScanError("Nmap returned no data for the requested host")
    return scanner


def scan_tcp(target: str, ports: str) -> List[Dict[str, Any]]:
    """Use a non-privileged TCP connect scan with existing service detection."""
    return _format_results(_scan(target, "-sT -sV -n", ports))


def scan_udp(target: str, ports: str) -> List[Dict[str, Any]]:
    """Optional loopback UDP scan; Nmap may require elevated privileges."""
    return _format_results(_scan(target, "-sU -n", ports))


def scan_os(target: str, ports: str) -> List[Dict[str, Any]]:
    """Return OS guesses as host metadata rather than duplicate port findings."""
    scanner = _scan(target, "-O -n", ports)
    return [{
        "host": host,
        "state": "observation",
        "protocol": "n/a",
        "port": None,
        "service": "os-detection",
        "product_version": (
            scanner[host].get("osmatch", [{}])[0].get("name", "")
            if scanner[host].get("osmatch") else "No OS match reported"
        ),
    } for host in scanner.all_hosts()]
