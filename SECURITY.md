# Security scope

NetScan is an educational defensive lab. Live scans are confined to single IPv4 loopback addresses with bounded numeric port selection. CI uses an owned temporary loopback service for its Nmap integration and mocks other scanner and NVD responses. Do not point earlier unrestricted repository versions at third-party systems.

Do not publish report files that contain real service inventories. The existing tracked reports are historical examples; new local reports use an ignored directory. NVD queries are optional and send service/product keywords to the external provider; do not request enrichment for sensitive inventory. Candidate matches are not verified vulnerabilities.

The repository uses automated SAST, dependency and current-tree secret checks. Historical reports and Git history are not rewritten or independently cleared by these checks.

Report potential vulnerabilities privately to the repository owner; avoid public disclosure of sensitive findings or credentials.
