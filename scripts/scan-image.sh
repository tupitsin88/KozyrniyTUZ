#!/usr/bin/env bash
set -euo pipefail

container=${1:?Usage: scan-image.sh CONTAINER OUTPUT_DIR}
output=${2:?Usage: scan-image.sh CONTAINER OUTPUT_DIR}

mkdir -p "$output"
image=$(docker container inspect --format '{{.Image}}' "$container")
docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$image" > "$output/image.txt"
read -r image_id platform < "$output/image.txt"
trivy image --image-src docker --platform "$platform" --scanners vuln --list-all-pkgs \
  --format json --output "$output/image-scan.json" "$image_id"
jq -e '
  any(.Results[]; .Type == "alpine" and (.Packages | length) > 0) and
  any(.Results[]; .Target == "app/club-membership" and .Type == "gobinary" and (.Packages | length) > 0)
' "$output/image-scan.json" > /dev/null || { echo "Missing Alpine or Go package inventory" >&2; exit 1; }
trivy convert --format cyclonedx --output "$output/sbom.cdx.json" "$output/image-scan.json"
trivy version --format json > "$output/trivy-version.json"
