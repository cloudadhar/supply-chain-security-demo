#!/usr/bin/env bash
# STEP 2 - SBOM: "know what you ship".
# Generate the bill of materials from the IMAGE (not the source repo):
# the image is what actually runs, including OS packages from the base.
source "$(dirname "$0")/lib.sh"
need syft jq
REF="$(digest_ref)"

banner "SBOM  ($VARIANT)  with Syft"
run syft scan "registry:${REF}" \
  -o "cyclonedx-json=${OUT}/sbom.cdx.json" \
  -o "spdx-json=${OUT}/sbom.spdx.json" \
  -o "syft-table=${OUT}/sbom.txt" -q

total=$(jq '[.components[] | select(.purl)] | length' "$OUT/sbom.cdx.json")
ok "CycloneDX: reports/$VARIANT/sbom.cdx.json   ($total packages)"
ok "SPDX:      reports/$VARIANT/sbom.spdx.json"

echo
echo "${C_BOLD}Packages by ecosystem:${C_RESET}"
jq -r '[.components[] | select(.purl) | .purl | capture("^pkg:(?<t>[^/]+)/").t]
       | group_by(.) | map("  \(.[0]): \(length)") | .[]' "$OUT/sbom.cdx.json"

echo
echo "${C_BOLD}Where is Werkzeug, and which version?${C_RESET}  (the question you get asked on CVE day)"
grep -iE '^(NAME|werkzeug|flask|jinja2|openssl|libssl)' "$OUT/sbom.txt" | head -12 || true
