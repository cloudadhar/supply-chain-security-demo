#!/usr/bin/env bash
# Install the exact tool versions used in this demo into ./bin,
# verifying each download against a SHA-256 that is PINNED IN THIS FILE.
#
# Why pin the hash here instead of trusting the checksums file next to the
# download? In March 2026 Trivy's own release pipeline was hijacked and a
# malicious v0.69.4 was published through the official channels (GHSA-69fq-xp46-6x23).
# A checksum fetched from the same place as the binary would have matched.
# Your security tools are part of your supply chain too.
source "$(dirname "$0")/lib.sh"

TRIVY_VERSION=0.76.2
SYFT_VERSION=1.57.2
COSIGN_VERSION=3.1.6
BIN="${ROOT}/bin"
mkdir -p "$BIN"

os="$(uname -s)"; arch="$(uname -m)"
case "$os/$arch" in
  Linux/x86_64)                 TRIVY_ASSET="Linux-64bit";  GOOS=linux;  GOARCH=amd64 ;;
  Linux/aarch64|Linux/arm64)    TRIVY_ASSET="Linux-ARM64";  GOOS=linux;  GOARCH=arm64 ;;
  Darwin/x86_64)                TRIVY_ASSET="macOS-64bit";  GOOS=darwin; GOARCH=amd64 ;;
  Darwin/arm64)                 TRIVY_ASSET="macOS-ARM64";  GOOS=darwin; GOARCH=arm64 ;;
  *) fail "unsupported platform $os/$arch - install trivy, syft, cosign manually"; exit 1 ;;
esac

# Pinned SHA-256 values (from the official release checksum files, 26 Nov 2026)
# (a case statement, not an associative array, so it also works on macOS's bash 3.2)
sha_for() {
  case "$1" in
    trivy_Linux-64bit) echo bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf ;;
    trivy_Linux-ARM64) echo ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3 ;;
    trivy_macOS-64bit) echo e08bb9ea449ecf66c6bfb03cbb8697c503ff33d35fc585c9747e3eaeb7ed4c7b ;;
    trivy_macOS-ARM64) echo ae7ea358326960406b703c77b2ac490190797d80b306b5b50c2a27221da0a5b8 ;;
    syft_linux_amd64) echo ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b ;;
    syft_linux_arm64) echo 8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6 ;;
    syft_darwin_amd64) echo 73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908 ;;
    syft_darwin_arm64) echo 38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224 ;;
    cosign_linux_amd64) echo 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 ;;
    cosign_linux_arm64) echo bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334 ;;
    cosign_darwin_amd64) echo a91eebd5824c1d40a2f3fb730a65f470ec0acf99e5c63dc7b79c322eeb9b5549 ;;
    cosign_darwin_arm64) echo 0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba ;;
    *) fail "no pinned checksum for $1"; exit 1 ;;
  esac
}

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

fetch_verified() { # url file expected_sha
  curl -sSfL -o "$2" "$1"
  local got; got="$(sha256 "$2")"
  if [[ "$got" != "$3" ]]; then
    fail "CHECKSUM MISMATCH for $(basename "$2")"; echo "  expected $3"; echo "  got      $got"
    rm -f "$2"; exit 1
  fi
  ok "verified $(basename "$2")  sha256:${got:0:16}…"
}

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

banner "Installing pinned + checksum-verified tools into ./bin"

fetch_verified "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TRIVY_ASSET}.tar.gz" \
  "$tmp/trivy.tgz" "$(sha_for trivy_${TRIVY_ASSET})"
tar -xzf "$tmp/trivy.tgz" -C "$BIN" trivy

fetch_verified "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_${GOOS}_${GOARCH}.tar.gz" \
  "$tmp/syft.tgz" "$(sha_for syft_${GOOS}_${GOARCH})"
tar -xzf "$tmp/syft.tgz" -C "$BIN" syft

fetch_verified "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-${GOOS}-${GOARCH}" \
  "$BIN/cosign" "$(sha_for cosign_${GOOS}_${GOARCH})"
chmod +x "$BIN/cosign" "$BIN/trivy" "$BIN/syft"

banner "Versions"
"$BIN/trivy" --version | head -1
"$BIN/syft" version | grep -E '^Version'
"$BIN/cosign" version 2>/dev/null | grep GitVersion

need docker jq python3
ok "docker, jq, python3 present"
echo
echo "Add the tools to your PATH for this shell:"
echo "  export PATH=\"${BIN}:\$PATH\""
echo
echo "Pre-download the Trivy vulnerability DB BEFORE you get on stage:"
echo "  make warmup"
