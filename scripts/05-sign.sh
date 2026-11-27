#!/usr/bin/env bash
# STEP 4 - SIGN + ATTEST: prove WHO built this exact digest, and attach the
# evidence (SBOM + scan result) to it in the registry.
source "$(dirname "$0")/lib.sh"
need cosign
REF="$(digest_ref)"

if [[ "$(cat "$OUT/gate.txt" 2>/dev/null)" == "FAIL" && "${FORCE_SIGN:-0}" != "1" ]]; then
  fail "gate failed for $VARIANT - refusing to sign. (FORCE_SIGN=1 to override for the demo)"
  exit 1
fi

# Local demo uses a key pair. CI uses KEYLESS signing (GitHub OIDC -> Fulcio cert,
# logged in Rekor) - see .github/workflows/supply-chain.yml.
mkdir -p "$KEYS"
export COSIGN_PASSWORD="${COSIGN_PASSWORD:-securityboat-demo}"
if [[ ! -f "$KEYS/cosign.key" ]]; then
  banner "Generate a demo signing key pair"
  (cd "$KEYS" && run cosign generate-key-pair)
fi

SIGN_EXTRA=$(cosign_sign_flags)
REGF=(${COSIGN_REG_FLAGS[@]+"${COSIGN_REG_FLAGS[@]}"})

banner "SIGN  ($VARIANT)  the digest - never the tag"
run cosign sign --yes --key "$KEYS/cosign.key" ${REGF[@]+"${REGF[@]}"} $SIGN_EXTRA "$REF"

banner "ATTEST the SBOM (CycloneDX) to the same digest"
run cosign attest --yes --key "$KEYS/cosign.key" ${REGF[@]+"${REGF[@]}"} $SIGN_EXTRA \
  --type cyclonedx --predicate "$OUT/sbom.cdx.json" "$REF"

banner "ATTEST the Trivy scan result"
run cosign attest --yes --key "$KEYS/cosign.key" ${REGF[@]+"${REGF[@]}"} $SIGN_EXTRA \
  --type vuln --predicate "$OUT/trivy.cosign-vuln.json" "$REF"

banner "What now lives next to the image in the registry"
cosign tree ${REGF[@]+"${REGF[@]}"} "$REF" 2>/dev/null | tee "$OUT/cosign-tree.txt" || true
echo SIGNED > "$OUT/signed.txt"
ok "signed + 2 attestations pushed for ${REF#*@}"
