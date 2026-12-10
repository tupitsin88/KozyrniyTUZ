#!/usr/bin/env bash
set -euo pipefail

output=${1:?Usage: scan-dependencies.sh OUTPUT_DIR}
mkdir -p "$output"
expected_go=$(awk '$1 == "go" {print "go" $2}' go.mod | tr -d '\r')
{
  echo "checked_commit=$(git rev-parse HEAD)"
  echo "scanned_at=$(date -u +%FT%TZ)"
  echo "run_id=${GITHUB_RUN_ID:-local}"
  echo "run_attempt=${GITHUB_RUN_ATTEMPT:-local}"
  go version
  echo "node=$(node --version) npm=$(npm --version)"
  echo "GOOS=linux GOARCH=amd64 CGO_ENABLED=0 govulncheck -json ./cmd/server"
  echo "npm audit --package-lock-only --include=dev --json"
  sha256sum go.mod go.sum package.json package-lock.json
} > "$output/run-info.txt"

go_status=0
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 govulncheck -json ./cmd/server > "$output/go-vuln.json" || go_status=$?
npm_status=0
npm audit --package-lock-only --include=dev --json > "$output/npm-audit.json" || npm_status=$?
printf 'govulncheck_exit=%s\nnpm_audit_exit=%s\n' "$go_status" "$npm_status" >> "$output/run-info.txt"

if ((go_status != 0)); then
  echo "govulncheck failed with exit code $go_status" >&2
  exit 1
fi
root=$(go list -m -f '{{.Path}}/cmd/server')
jq -es --arg root "$root" --arg go "$expected_go" '
  any(.[]; .config.go_version == $go and .config.scan_level == "symbol") and
  any(.[]; any(.SBOM.roots[]?; . == $root))
' "$output/go-vuln.json" > /dev/null || { echo "Missing server scan or unexpected Go toolchain" >&2; exit 1; }

# npm audit also exits 1 when a complete report contains advisories.
jq -e --argjson status "$npm_status" '
  .auditReportVersion == 2 and .error == null and (.vulnerabilities | type == "object") and
  .metadata.dependencies.dev > 0 and (.metadata.vulnerabilities.total | type == "number") and
  ($status == 0 or ($status == 1 and .metadata.vulnerabilities.total > 0))
' "$output/npm-audit.json" > /dev/null || { echo "Incomplete npm audit (exit $npm_status)" >&2; exit 1; }
