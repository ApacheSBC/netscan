#!/usr/bin/env bash
# Release archive checksum verified on the Linux x86_64 CI runner.
set -euo pipefail
url="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz"
sha="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl --fail --silent --show-error --location --retry 3 "$url" -o "$tmp/release.tar.gz"
printf '%s  %s\n' "$sha" "$tmp/release.tar.gz" | sha256sum --check
tar -xzf "$tmp/release.tar.gz" -C "$tmp" trivy
mkdir -p "$HOME/.local/bin"
install -m 0755 "$tmp/trivy" "$HOME/.local/bin/trivy"
if [[ -n "${GITHUB_PATH:-}" ]]; then
  printf '%s\n' "$HOME/.local/bin" >> "$GITHUB_PATH"
fi
"$HOME/.local/bin/trivy" --version
