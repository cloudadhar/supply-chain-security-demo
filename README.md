# Securing the Software Supply Chain — SBOM · Trivy · Cosign

Demo repo for **"Securing the Software Supply Chain: SBOMs, Image Signing & Verification with Cosign & Trivy"**
SecurityBoat Community, Pune Chapter · 29 Nov 2026 · Gangadhar Ure (CloudAdhar)

One small Flask app, built twice:

| | `Dockerfile.vulnerable` (BEFORE) | `Dockerfile` (AFTER) |
|---|---|---|
| Base image | `python:3.9-slim-bullseye` (end-of-life) | `python:3.13-slim` (pin by digest) |
| Dependencies | 2022-era pins | current patched pins |
| Build | single stage | multi-stage, no build tools at runtime |
| User / healthcheck | root, none | UID 10001, HEALTHCHECK |
| Pipeline result | **gate FAILS → not signed** | gate passes → signed + attested → verified |

```
 build ──► SBOM ──► scan ──► GATE ──► sign + attest ──► verify ──► deploy
 docker    Syft     Trivy    policy    Cosign             Cosign     Kyverno (optional)
```

## Quick start (laptop)

Needs: Docker, `jq`, `python3`, `make`, `curl`. Linux or macOS (Intel/Apple Silicon).

```bash
make tools                       # pinned trivy/syft/cosign into ./bin, SHA-256 verified
export PATH="$PWD/bin:$PATH"
make warmup                      # Trivy DB + base images: DO THIS BEFORE THE TALK
make demo                        # BEFORE vs AFTER, end to end (~2-4 min)
make open                        # opens reports/index.html
```

Live on stage, one command at a time (press **Enter** to run each):

```bash
make demo-live
OFFLINE=1 make demo-live         # venue Wi-Fi died? no Sigstore/internet needed
```

Run a single variant / single step:

```bash
make step VARIANT=vulnerable
make scan VARIANT=secure
```

## What each step shows

| Step | Script | Talking point |
|---|---|---|
| Build | `02-build.sh` | Record the **digest**. Tags move, digests don't. |
| SBOM | `03-sbom.sh` | Syft → CycloneDX + SPDX from the *image*, so base-OS packages are included. "Where is Werkzeug?" answered in a second. |
| Scan | `04-scan.sh` | Trivy image scan (table / JSON / SARIF / cosign-vuln), **re-scan from the SBOM alone**, Dockerfile misconfig check (root user, no healthcheck). |
| Gate | `04-scan.sh` | `--severity CRITICAL --ignore-unfixed --exit-code 1`: fail on what you *can* fix. |
| Sign + attest | `05-sign.sh` | Refuses to sign if the gate failed. Signs the digest, attaches SBOM + scan as signed attestations. `cosign tree` shows them in the registry. |
| Verify | `06-verify.sh` | Verifies signature + SBOM attestation, then **pushes a tampered image to the same tag** — verification rejects it. |
| Report | `report/build_report.py` | One HTML page: before/after delta, severity split, OS vs app CVEs, Dockerfile findings, gate/sign/verify badges. |

All outputs land in `reports/<variant>/`:
`sbom.cdx.json`, `sbom.spdx.json`, `sbom.txt`, `trivy.json`, `trivy.sarif`, `trivy.txt`, `trivy-from-sbom.txt`, `trivy-config.json`, `trivy.cosign-vuln.json`, `verify-*.json`, `cosign-tree.txt`, and `reports/index.html`.

## CI: GitHub Actions (`.github/workflows/supply-chain.yml`)

Matrix over both variants. For each: build + push to GHCR (with BuildKit SLSA provenance) → Syft SBOM → Trivy scan → SARIF to the **Security** tab → gate → **keyless** Cosign sign + attest (GitHub OIDC → Fulcio cert → Rekor log) → verify against the workflow identity → job summary table → artifacts.

- Every action is **pinned to a commit SHA**.
- Trivy / Syft / Cosign come from `scripts/00-tools.sh` with **SHA-256 values pinned in the repo**, not from a checksum file downloaded next to the binary.
- The vulnerable job's gate is `continue-on-error` so the run shows the contrast; the secure job is enforced. Nothing is signed on pull requests.

To use: push this repo to GitHub, enable Actions. Make the GHCR package public if you want to verify without logging in.

Verify a CI-signed image from your laptop:

```bash
cosign verify ghcr.io/<org>/<repo>@sha256:<digest> \
  --certificate-identity "https://github.com/<org>/<repo>/.github/workflows/supply-chain.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Why the tools are pinned this hard

In March 2026, Trivy itself was hit: attackers used a leftover credential to publish a malicious **v0.69.4** release through the official channels and force-pushed 76 of 77 `trivy-action` tags to credential-stealing code (GHSA-69fq-xp46-6x23 / CVE-2026-33634). Pipelines pinned to commit SHAs were not affected. Your security tooling is part of your supply chain — this repo pins tool versions, tool hashes and action SHAs for exactly that reason.

## Stage checklist (night before)

- [ ] `make tools && make warmup` on the presenting laptop
- [ ] `make demo` once end to end, then `make clean`
- [ ] `OFFLINE=1 make demo` once with Wi-Fi off
- [ ] Terminal font ≥ 20 pt, dark theme; browser tab with `reports/index.html` from a successful run as a backup
- [ ] GitHub Actions run from `main` open in a tab (Security tab + job summary)
- [ ] `docker ps` shows `demo-registry`

## Optional: enforce in Kubernetes

`k8s/kyverno-verify-images.yaml` — admission policy that only admits images signed by this repo's workflow on `main` and carrying a signed CycloneDX SBOM attestation. Check your Kyverno version's support for Cosign v3 bundles before relying on it.

## Tool versions

Trivy 0.76.2 · Syft 1.57.2 · Cosign 3.1.6 (pinned in `scripts/00-tools.sh`, checked 26 Nov 2026).

---
CloudAdhar · youtube.com/@cloudadhar · linkedin.com/in/gangadharure
