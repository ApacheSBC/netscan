# NetScan — defensive network exposure lab

[![NetScan lab verification](https://github.com/ApacheSBC/netscan/actions/workflows/security.yml/badge.svg)](https://github.com/ApacheSBC/netscan/actions/workflows/security.yml)

A Python portfolio project that converts bounded Nmap observations into explanatory exposure-review priorities and JSON/HTML reports. The current lab permits **only a single IPv4 loopback address** (including `localhost`) and at most 1,024 explicitly validated ports per scan. An offline synthetic mode demonstrates the complete reporting pipeline without Nmap, privileges, network scans or external API calls.

## Architecture

```mermaid
flowchart LR
    A["Offline demo"] --> C["Normalized observations"]
    B["Validated loopback + Nmap"] --> C
    C --> D["Heuristic exposure review"]
    D --> E["Optional NVD keyword candidates"]
    D --> F["JSON / HTML reports"]
    E --> F
    G["GitHub Actions"] --> H["Tests + one local integration"]
    G --> I["SAST / dependency / secret checks"]
    H --> J["Evidence artifacts"]
    I --> J
```

The scanner adapter accepts only bounded numeric ports and a loopback literal; user input cannot add arbitrary Nmap arguments. TCP uses connect scanning rather than requiring root. Optional UDP and OS observations may require elevated privileges on the local host and are covered by mocked contract tests, not claimed as live-verified. OS guesses and uncertain open/filtered results are informational, not open-port findings. A failed, incomplete or timed-out scan returns an error rather than a misleading empty success.

## Quick start — no live scanning

Python 3.12+ (CI runs 3.13).

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python run.py --demo
```

The demo generates timestamped reports in `local-reports/`:

```text
Target: SYNTHETIC DEMO — no network traffic
Heuristic review priorities (not confirmed vulnerabilities):
Critical: 0
High: 0
Medium: 1
Low: 1
Info: 1
```

These three observations are synthetic. They are not measurements of a real network or evidence of vulnerability exploitation.

## Local integration

Install Nmap on your own machine if you want to test the adapter. Use one known loopback service that you control, for example `python run.py 127.0.0.1 --ports 8765` when you have deliberately started a local lab service on that port. The scanner rejects non-loopback hosts, host ranges, arbitrary arguments and oversized port lists. `--udp` and `--os` are optional local modes; Nmap may require privileges to use them. Do not elevate the entire Python application unnecessarily.

Use `--no-report` to skip files or `--output` to select a local output directory.

`--cve` is an explicit opt-in during a loopback scan: it sends service/product keyword strings (not the host address as a separate field) to NIST NVD over HTTPS. Queries are bounded, deduplicated and spaced; a failed lookup is distinguishable from no match. Keyword matches are **unverified candidates** requiring manual product/version applicability checks. No CVE lookup is made in demo mode. CI mocks NVD responses and does not query the live API.

## What the results mean

- Port-based Critical/High/Medium/Low labels are heuristic review priorities, not validated vulnerabilities or CVSS severity. An open port alone does not establish a flaw, misconfiguration, exploitation or unauthorised exposure.
- Closed/filtered ports are excluded; open/filtered ambiguity and OS metadata appear as Info. Unknown open ports still deserve review.
- Reports escape external strings before rendering HTML. Existing report files are never overwritten; write failures return a nonzero exit.
- Exit codes: 0 completed, 1 scan/report error, 2 invalid arguments or incomplete opt-in CVE enrichment.
- Historical reports under `reports/` are retained as prior project evidence. They are not results of the current lab, and their external target is no longer within the live scanner's scope. New reports default to an ignored directory to avoid committing service inventory.

## Verification

```bash
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q -rs
```

The actual Nmap integration test starts a temporary HTTP service bound to 127.0.0.1 and scans only its allocated port. It skips locally if Nmap is unavailable; CI installs Nmap and explicitly requires that test to pass. Other tests exercise scope validation, mocked TCP/UDP/OS observations, failed scans and NVD responses, priority classification, report escaping, error propagation, demo isolation and scanner-report verification.

| CI control | Policy |
|---|---|
| Bandit | Medium/high severity and medium/high confidence findings in application code fail CI |
| pip-audit | Known advisory in pinned Linux runtime and test dependencies fails CI |
| Trivy | Secret findings in tracked candidate snapshot fail CI; matched values/snippets are removed from artifacts |
| Scan-only negative controls | Confirm Bandit and pip-audit reject temporary insecure source / outdated dependency manifest; fixtures are never run or installed |

CI uses read-only repository permissions, commit-pinned Actions, pinned scanner versions, and a checksum-verified Trivy release archive. The Linux runner supplies Nmap from the OS package repository; its version is recorded in the evidence. See [GitHub Actions runs](https://github.com/ApacheSBC/netscan/actions) for actual test results, synthetic demo reports and scanner artifacts (30-day retention). CI pass status does not establish required branch protection.

## Scope and limitations

Educational defensive lab, not a penetration-testing engagement, production vulnerability scanner, or evidence of comprehensive network coverage. No external targets, live NVD requests, privileged UDP/OS checks or cloud deployments are run in CI. Python dependency scans do not assess the installed Nmap binary or OS packages. The current-tree secret scan does not establish clearance of historical commits. Only test systems you control or have permission to assess.

Author: [ApacheSBC](https://github.com/ApacheSBC).
