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

## Hands-on lab: find the vulnerabilities, fix them, prove the fix

Follow these steps yourself after the session. You will run the BEFORE image, read what the tools report, fix it the same way `Dockerfile` does, and watch the gate turn from FAIL to PASS.

### Part 0: Setup (once)

```bash
git clone https://github.com/cloudadhar/supply-chain-security-demo.git
cd supply-chain-security-demo
make tools                       # trivy, syft, cosign into ./bin (SHA-256 verified)
export PATH="$PWD/bin:$PATH"
make warmup                      # Trivy DB + base images
make registry                    # local registry on localhost:5000
```

> **`zsh: command not found: trivy`?** The tools live in `./bin`, and `export PATH` only lasts for the current terminal window. In every new terminal, run `export PATH="$PWD/bin:$PATH"` again from the repo folder, or call the tools directly as `./bin/trivy`, `./bin/syft` and `./bin/cosign`. The `make` targets don't need this, because the Makefile adds `./bin` itself. To make it permanent, add `export PATH="$HOME/Documents/GitHub/supply-chain-security-demo/bin:$PATH"` (your repo path) to `~/.zshrc`.
>
> macOS: if port 5000 is busy, turn off **AirPlay Receiver** (System Settings → General → AirDrop & Handoff).

### Part 1: BEFORE fixing (vulnerable image)

**Step 1. Build, generate the SBOM, scan and gate**

```bash
make build sbom scan VARIANT=vulnerable
```

Expected: `GATE FAILED - fixable CRITICAL vulnerabilities found; release blocked`.

**Step 2. Look at what is inside (SBOM)**

```bash
wc -l reports/vulnerable/sbom.txt                      # how many packages?
grep -iE 'django|werkzeug|flask' reports/vulnerable/sbom.txt
```

**Step 3. Read the scan results**

```bash
less reports/vulnerable/trivy.txt                      # full table
# Only the CRITICAL ones that have a fix (what the gate blocks on):
jq -r '.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL" and .FixedVersion!=null and .FixedVersion!="")
       | "\(.PkgName)\t\(.InstalledVersion) -> \(.FixedVersion)\t\(.VulnerabilityID)"' \
   reports/vulnerable/trivy.json | sort -u
```

Note down for each finding: the package, whether it comes from the **OS** (Debian) or the **app** (pip), and the fixed version.

**Step 4. Check the Dockerfile itself (misconfigurations)**

```bash
./bin/trivy config Dockerfile.vulnerable                     # root user, no HEALTHCHECK, etc.
```

**Step 5. Try to sign it (it should refuse)**

```bash
make sign VARIANT=vulnerable                           # refuses: the gate failed
```

### Part 2: Fix the vulnerabilities

Work on your own branch so you can always go back:

```bash
git checkout -b my-fix
```

Edit `Dockerfile.vulnerable` and `app/requirements-vulnerable.txt`. Fix one thing at a time and re-scan after each fix (Step 10) so you see what each change removed.

| # | Problem found | Fix |
|---|---|---|
| 6 | End-of-life base image `python:3.9-slim-bullseye` brings OS CVEs | `FROM python:3.13-slim` (later pin by digest: `make pin-base`) |
| 7 | Old Python packages (Flask 2.2.2, Werkzeug 2.2.2, requests 2.25.1, urllib3 1.26.5, gunicorn 20.1.0) | Use the fixed versions from Step 3, or copy the pins from `app/requirements.txt` |
| 8 | `django==3.2.12` is not used by the app at all | Delete the line. The best fix is removing what you don't need. |
| 9 | Runs as root, no healthcheck, build tools in the final image | Multi-stage build, `USER 10001`, `HEALTHCHECK` (copy the pattern from `Dockerfile`) |

**Step 10. Re-scan after each fix**

```bash
make build sbom scan VARIANT=vulnerable
```

Watch the CRITICAL / HIGH counts drop. Repeat until you see `GATE PASSED`.

### Part 3: AFTER fixing (prove it)

**Step 11. Sign, attest and verify**

```bash
make sign verify report VARIANT=vulnerable
make open
```

Expected: the signature is valid, the SBOM attestation is valid, and the **tampered image is REJECTED**.

**Step 12. Compare with the reference fix**

```bash
make step VARIANT=secure                               # the hardened Dockerfile from this repo
make report && make open                               # before/after side by side
diff Dockerfile.vulnerable Dockerfile                  # how close did you get?
```

**Step 13. Go back to the original (optional)**

```bash
git checkout main                                      # your fix stays on the my-fix branch
make clean
```

### Checklist: what "fixed" means

- [ ] Gate passes: no fixable CRITICAL vulnerabilities
- [ ] Current, supported base image (ideally pinned by digest)
- [ ] Only the dependencies the app actually uses, at patched versions
- [ ] Non-root user and a healthcheck; `trivy config` is clean
- [ ] Image signed, SBOM attested, `cosign verify` passes
- [ ] A tampered image is rejected

**Bonus:** push your `my-fix` branch to your own fork and open the **Actions** tab. The same steps run in CI with keyless signing, and your findings show up in the **Security** tab.

## CI: GitHub Actions (`.github/workflows/supply-chain.yml`)

Matrix over both variants. For each: build + push to GHCR (with BuildKit SLSA provenance) → Syft SBOM → Trivy scan → SARIF to the **Security** tab → gate → **keyless** Cosign sign + attest (GitHub OIDC → Fulcio cert → Rekor log) → verify against the workflow identity → job summary table → artifacts.

- Every action is **pinned to a commit SHA**.
- Trivy / Syft / Cosign come from `scripts/00-tools.sh` with **SHA-256 values pinned in the repo**, not from a checksum file downloaded next to the binary.
- The vulnerable job's gate is `continue-on-error` so the run shows the contrast; the secure job is enforced. Nothing is signed on pull requests.

To use: push this repo to GitHub, enable Actions. Make the GHCR package public if you want to verify without logging in.

Verify a CI-signed image from your laptop:

```bash
./bin/cosign verify ghcr.io/<org>/<repo>@sha256:<digest> \
  --certificate-identity "https://github.com/<org>/<repo>/.github/workflows/supply-chain.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Why the tools are pinned this hard

In March 2026, Trivy itself was hit: attackers used a leftover credential to publish a malicious **v0.69.4** release through the official channels and force-pushed 76 of 77 `trivy-action` tags to credential-stealing code (GHSA-69fq-xp46-6x23 / CVE-2026-33634). Pipelines pinned to commit SHAs were not affected. Your security tooling is part of your supply chain — this repo pins tool versions, tool hashes and action SHAs for exactly that reason.

## Live demo run sheet (on stage)

**Reset first** (after any practice run):

```bash
git checkout main && git status        # main, nothing to commit
make clean                             # removes old reports; keeps keys, tools and registry
```

**Live, in a fresh terminal:**

```bash
cd ~/Documents/GitHub/supply-chain-security-demo
export PATH="$PWD/bin:$PATH"                     # tools in ./bin (needed in every new terminal)
docker ps | grep demo-registry || make registry  # local registry on :5000
make demo-live                                   # press Enter before each command
make open                                        # HTML before/after report
```

| Act | What the audience sees | Say |
|---|---|---|
| 1. Vulnerable | SBOM (~127 packages), Trivy finds CRITICALs (e.g. Django 3.2.12), **GATE FAILED**, signing refused | "Fail on what you *can* fix. This image never gets signed." |
| 2. Secure | Gate passes, Cosign signs, SBOM attestation attached, `cosign verify` valid, **tampered image REJECTED** | "Same tag, different digest, so verification catches it." |
| 3. Report | `reports/index.html`: before/after delta, severity split, badges | "One page your auditor can read." |
| 4. CI | GitHub **Actions** run: vulnerable blocked, secure signed keylessly. **Rekor** link in the job summary. **Security** tab with Trivy findings. `supply-chain-report` artifact | "Same pipeline, no keys to manage, public transparency log." |

**If something breaks:**

| Problem | Fix |
|---|---|
| `command not found: trivy` | `export PATH="$PWD/bin:$PATH"` or use `./bin/trivy` |
| Registry won't start on :5000 (macOS) | Turn off AirPlay Receiver, then `make registry` |
| Venue Wi-Fi is down | `OFFLINE=1 make demo-live` |
| Docker not running | Start Docker Desktop, wait for "running", then retry |
| Anything else | Switch to the open browser tab with the last green GitHub Actions run and walk through it |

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
