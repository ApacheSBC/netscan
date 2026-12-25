"""CLI for the bounded NetScan lab."""

from __future__ import annotations

import argparse
import sys

from .cve import enrich_results
from .demo import demo_results
from .report import generate_reports
from .risk import assess_risk, summarise_risks
from .scanner import ScanError, scan_os, scan_tcp, scan_udp, validate_ports, validate_target


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NetScan - loopback-only defensive security lab")
    parser.add_argument("target", nargs="?", help="single IPv4 loopback address or localhost")
    parser.add_argument("--demo", action="store_true", help="offline synthetic report; no scans or API calls")
    parser.add_argument("--ports", default="1-1024", help="numeric port list/range (max 1024)")
    parser.add_argument("--udp", action="store_true", help="optional loopback UDP scan")
    parser.add_argument("--os", action="store_true", help="optional loopback OS observation")
    parser.add_argument("--cve", action="store_true", help="opt-in NVD keyword candidates (external API)")
    parser.add_argument("--output", default="local-reports", help="report output directory")
    parser.add_argument("--no-report", action="store_true", help="skip report files")
    return parser


def main(argv=None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.demo:
        if args.target or args.udp or args.os or args.cve or args.ports != "1-1024":
            parser.error("--demo cannot be combined with a live target or scan options")
        target = "SYNTHETIC DEMO — no network traffic"
    else:
        if not args.target:
            parser.error("provide a loopback target or --demo")
        try:
            target = validate_target(args.target)
            validate_ports(args.ports)
        except ValueError as exc:
            parser.error(str(exc))
    print("NetScan — authorised local lab only")
    print(f"Target: {target}")
    try:
        if args.demo:
            results = demo_results()
        else:
            results = scan_tcp(target, args.ports)
            if args.udp:
                results.extend(scan_udp(target, args.ports))
            if args.os:
                results.extend(scan_os(target, args.ports))
        assessed = assess_risk(results)
        results = enrich_results(assessed) if args.cve else assessed
        summary = summarise_risks(results)
        print("Heuristic review priorities (not confirmed vulnerabilities):")
        for level, count in summary["counts"].items():
            print(f"{level}: {count}")
        for finding in summary["critical_findings"] + summary["high_findings"]:
            print(f"- {finding.get('host')}:{finding.get('port')} — {finding.get('risk_reason')}")
        if not args.no_report:
            generate_reports(results, summary, target, args.output)
        if any(item.get("cve_status") == "lookup failed" for item in results):
            print("Scan complete but CVE enrichment was incomplete.", file=sys.stderr)
            return 2
    except (ScanError, OSError, TypeError) as exc:
        print(f"NetScan failed: {exc}", file=sys.stderr)
        return 1
    print("Workflow complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
