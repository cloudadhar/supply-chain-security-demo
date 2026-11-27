#!/usr/bin/env bash
# Shared settings and helpers for every demo step.
# shellcheck disable=SC2034  # variables are used by the scripts that source this file
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ---- configuration (override with env vars) --------------------------------
REGISTRY="${REGISTRY:-localhost:5000}"          # local registry = works offline on stage
IMAGE_NAME="${IMAGE_NAME:-cloudadhar/supply-chain-demo}"
VARIANT="${VARIANT:-secure}"                     # secure | vulnerable
IMAGE="${REGISTRY}/${IMAGE_NAME}:${VARIANT}"
OUT="${ROOT}/reports/${VARIANT}"
KEYS="${ROOT}/.keys"                             # git-ignored
GATE_SEVERITY="${GATE_SEVERITY:-CRITICAL}"       # what fails the build
# OFFLINE=1 -> sign/verify without public Sigstore (Rekor/Fulcio/TUF).
#              Use it when venue Wi-Fi is unreliable. Online is the default.
OFFLINE="${OFFLINE:-0}"
# DEMO_PAUSE=1 -> print each command and wait for <Enter> before running it.
DEMO_PAUSE="${DEMO_PAUSE:-0}"

mkdir -p "$OUT"

# fd 3 = the real terminal, so `run cmd > file` still shows the command on screen
exec 3>&1

# Plain-HTTP local registries need these for syft / cosign / trivy
if [[ "$REGISTRY" == localhost:* || "$REGISTRY" == 127.0.0.1:* ]]; then
  export SYFT_REGISTRY_INSECURE_USE_HTTP=true
  COSIGN_REG_FLAGS=(--allow-http-registry)
  TRIVY_REG_FLAGS=(--insecure)
else
  COSIGN_REG_FLAGS=()
  TRIVY_REG_FLAGS=()
fi

# ---- pretty output ---------------------------------------------------------
if [[ -t 1 ]]; then
  C_RESET=$'\e[0m'; C_BOLD=$'\e[1m'; C_CYAN=$'\e[36m'; C_GREEN=$'\e[32m'
  C_RED=$'\e[31m'; C_YELLOW=$'\e[33m'; C_DIM=$'\e[2m'
else
  C_RESET=""; C_BOLD=""; C_CYAN=""; C_GREEN=""; C_RED=""; C_YELLOW=""; C_DIM=""
fi

banner() { printf '\n%s━━━ %s ━━━%s\n' "${C_BOLD}${C_CYAN}" "$*" "${C_RESET}"; }
ok()     { printf '%s✔ %s%s\n' "${C_GREEN}" "$*" "${C_RESET}"; }
warn()   { printf '%s! %s%s\n' "${C_YELLOW}" "$*" "${C_RESET}"; }
fail()   { printf '%s✘ %s%s\n' "${C_RED}" "$*" "${C_RESET}"; }

# run: show the command (like a live terminal), optionally pause, then execute.
run() {
  printf '%s$ %s%s\n' "${C_BOLD}" "$*" "${C_RESET}" >&3
  if [[ "$DEMO_PAUSE" == "1" ]]; then read -r -s -p "" </dev/tty; fi
  "$@"
}

need() {
  for t in "$@"; do
    command -v "$t" >/dev/null 2>&1 || { fail "missing tool: $t (run: make tools)"; exit 1; }
  done
}

# The digest is the identity of the image. Tags move; digests don't.
digest_ref() {
  local f="$OUT/image-ref.txt"
  [[ -s "$f" ]] || { fail "no image built for VARIANT=$VARIANT yet (run: make build VARIANT=$VARIANT)"; exit 1; }
  cat "$f"
}

cosign_sign_flags() {
  if [[ "$OFFLINE" == "1" ]]; then
    echo "--signing-config=${ROOT}/scripts/offline-signing-config.json"
  fi
}
cosign_verify_flags() {
  if [[ "$OFFLINE" == "1" ]]; then
    echo "--insecure-ignore-tlog=true"
  fi
}
