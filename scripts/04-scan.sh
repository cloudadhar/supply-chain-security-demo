#!/usr/bin/env bash
# STEP 3 - SCAN: find known vulnerabilities and misconfigurations, then GATE.
source "$(dirname "$0")/lib.sh"
need trivy jq
REF="$(digest_ref)"
TRIVY_COMMON=(--quiet --skip-db-update ${TRIVY_REG_FLAGS[@]+"${TRIVY_REG_FLAGS[@]}"})
# First call may refresh the vulnerability DB (Trivy only downloads when stale).
# OFFLINE=1 never touches the network - run `make warmup` beforehand.
FIRST=(--quiet ${TRIVY_REG_FLAGS[@]+"${TRIVY_REG_FLAGS[@]}"})
[[ "$OFFLINE" == "1" ]] && FIRST=("${TRIVY_COMMON[@]}")

banner "SCAN  ($VARIANT)  with Trivy"

# 3a. Human view - what you show the audience
run trivy image "${FIRST[@]}" --severity HIGH,CRITICAL --format table -o "$OUT/trivy.txt" "$REF"
head -60 "$OUT/trivy.txt"
echo "${C_DIM}  (full table: reports/$VARIANT/trivy.txt)${C_RESET}"

# 3b. Machine views - for the report, GitHub Security tab and attestation
trivy image "${TRIVY_COMMON[@]}" --format json        -o "$OUT/trivy.json"        "$REF"
trivy image "${TRIVY_COMMON[@]}" --format sarif       -o "$OUT/trivy.sarif"       "$REF"
trivy image "${TRIVY_COMMON[@]}" --format cosign-vuln -o "$OUT/trivy.cosign-vuln.json" "$REF"

# 3c. Scan the SBOM instead of the image: no image pull, seconds, re-runnable
#     every day against new CVEs. This is how you answer "are we affected?".
banner "Re-scan from the SBOM only (no image needed)"
run trivy sbom --quiet --skip-db-update --severity CRITICAL --format table -o "$OUT/trivy-from-sbom.txt" "$OUT/sbom.cdx.json"
head -25 "$OUT/trivy-from-sbom.txt"

# 3d. Misconfiguration scan of the Dockerfile (root user, no healthcheck, ...)
if [[ "$VARIANT" == "vulnerable" ]]; then DF=Dockerfile.vulnerable; else DF=Dockerfile; fi
banner "Dockerfile misconfiguration check ($DF)"
mkdir -p "$OUT/.cfg" && cp "$ROOT/$DF" "$OUT/.cfg/Dockerfile"
trivy config --quiet --skip-check-update --format json -o "$OUT/trivy-config.json" "$OUT/.cfg" || true
jq -r '[.Results[]?.Misconfigurations[]? | select(.Status=="FAIL")]
       | if length==0 then "  no failed checks" else .[] | "  [\(.Severity)] \(.ID) \(.Title)" end' \
       "$OUT/trivy-config.json"
rm -rf "$OUT/.cfg"

# Summary
echo
echo "${C_BOLD}Vulnerability summary${C_RESET}"
jq -r '[.Results[]?.Vulnerabilities[]?] as $v
  | ["CRITICAL","HIGH","MEDIUM","LOW"]
  | map(. as $s | "  \($s): \([$v[] | select(.Severity==$s)] | length)") | .[]' "$OUT/trivy.json"
fixable=$(jq '[.Results[]?.Vulnerabilities[]? | select(.FixedVersion != null and .FixedVersion != "")] | length' "$OUT/trivy.json")
echo "  fix available for: $fixable"

# 3e. The GATE - this is the line that blocks a release in CI
banner "POLICY GATE: fail on ${GATE_SEVERITY} with a fix available"
set +e
trivy image "${TRIVY_COMMON[@]}" --severity "$GATE_SEVERITY" --ignore-unfixed --exit-code 1 --format table "$REF" >/dev/null
rc=$?
set -e
if [[ $rc -eq 0 ]]; then
  ok "GATE PASSED - image may be signed and released"; echo PASS > "$OUT/gate.txt"
else
  fail "GATE FAILED - fixable ${GATE_SEVERITY} vulnerabilities found; release blocked"; echo FAIL > "$OUT/gate.txt"
  if [[ "${ENFORCE_GATE:-0}" == "1" ]]; then exit 1; fi
fi
