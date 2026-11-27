# Slide content and speaker notes

Talk: **Securing the Software Supply Chain: SBOMs, Image Signing & Verification with Cosign & Trivy**
SecurityBoat Community Pune · 29 Nov 2026 · ~35 min talk + ~10 min demo + Q&A

Rule for every slide: one message per slide, at most ~25 words on the slide. The detail goes in what you say.

---

## 1 · Title
**Securing the Software Supply Chain**
SBOMs · Image Signing & Verification with Cosign & Trivy
Gangadhar Ure · Lead DevSecOps, Wolters Kluwer · Founder, CloudAdhar
SecurityBoat Community · Pune · 29 Nov 2026

> Notes: Quick hello. "In the next 40 minutes we'll take one container image from a laptop to production and ask three questions at every step."

## 2 · About me
From **Linux support (2014)** → **Cloud & DevSecOps Lead**
12+ yrs · AWS, Azure, Kubernetes · AWS SA Pro · Security Specialty · CKA
Founder, **CloudAdhar** — "Building Cloud Futures"

> Notes: 30 seconds, max. Why this topic matters to you: you're the person who gets the 2 a.m. "are we affected?" message.

## 3 · Hook: the scanner got scanned
**March 19, 2026: Trivy, the security scanner, shipped malware.**
- Malicious **v0.69.4** published through the official release pipeline
- **76 of 77** `trivy-action` tags force-pushed to a credential stealer
- Teams that **pinned commit SHAs** were not affected

> Notes: Let it land. The tool in this talk's title was itself a supply-chain victim this year. The cause was a leftover credential from an earlier breach (late Feb) that was not rotated everywhere at once. Lesson: trust is not a property of a brand. It's evidence you can verify. Source: GHSA-69fq-xp46-6x23 / CVE-2026-33634.

## 4 · What is the software supply chain?
Source → Dependencies → Build/CI → Image → Registry → Deploy
Every arrow is an attack point.

> Notes: Walk the diagram. Examples per arrow: typosquatted package (deps), poisoned CI action (build, like the Trivy one), vulnerable base image (image), tag overwritten in registry (registry), unverified image pulled into the cluster (deploy). Most of your code isn't written by you: most of an image is base OS plus third-party packages.

## 5 · Three questions every release must answer
1. **What's inside?** → SBOM (Syft)
2. **Is it safe to ship?** → Scan + gate (Trivy)
3. **Is it really ours, unchanged?** → Sign + verify (Cosign)

> Notes: This is the whole talk on one slide. Everything else is detail.

## 6 · SBOM: know what you ship
- Machine-readable ingredient list: **CycloneDX** or **SPDX**
- Generate from the **image**, not just the repo (base OS packages count)
- Attach it to the image **digest** as a signed attestation

> Notes: The CVE-day question: "Do we use Werkzeug 2.2.2 anywhere?" Without SBOMs, that's a week of Slack messages. With them it's a `grep`. Demo command: `syft scan registry:<image@digest> -o cyclonedx-json=sbom.cdx.json`.

## 7 · Trivy: find it before production does
- Scans images, filesystems, **SBOMs**, Dockerfiles/IaC, secrets
- Gate on what you can fix: `--severity CRITICAL --ignore-unfixed --exit-code 1`
- Re-scan stored SBOMs daily; new CVEs appear after you ship

> Notes: A gate that fails on everything gets disabled within a week. Start with fixable criticals, then tighten. SARIF goes to the GitHub Security tab, so developers see findings where they work.

## 8 · Cosign: prove who built it
- Sign the **digest**, never the tag
- **Keyless:** CI's OIDC identity → short-lived Fulcio cert → Rekor transparency log
- Attest the SBOM + scan results to the same digest

> Notes: Tags are mutable pointers; a digest is the content hash. Keyless means no long-lived private key to leak. The certificate says "built by this repo's workflow, on main". A signature proves origin and integrity. It does NOT prove the image is vulnerability-free; that's why we attach the scan as evidence.

## 9 · The secure pipeline
Build → SBOM → Scan → **Gate** → Sign + Attest → Verify → Admit
(Docker · Syft · Trivy · policy · Cosign · Cosign · Kyverno)

> Notes: Point to the gate: nothing gets signed unless it passes. Point to admit: the cluster refuses anything that isn't signed by the right identity. That closes the loop.

## 10 · Live demo
**Before vs after: same app, two supply chains**
github.com/cloudadhar/supply-chain-security-demo  [QR code]

> Notes: Switch to terminal: `make demo-live`. Order: (1) vulnerable build → SBOM → scan → gate FAILS → sign refuses. (2) secure build → SBOM → scan → gate passes → sign + attest → `cosign tree`. (3) verify → tamper test: same tag, new digest, rejected. (4) open reports/index.html. Backup: pre-generated report in a browser tab, plus OFFLINE=1.

## 11 · Before vs after (fill in from your report)
| | Before | After |
|---|---|---|
| Vulnerabilities (total) | __ | __ |
| Critical | __ | __ |
| Packages shipped | __ | __ |
| Dockerfile issues | 2 | 0 |
| Signed + verified | ✘ | ✔ |

> Notes: Fill the numbers from your own `make demo` run the day before (reports/index.html top bar). Most of the drop comes from the base image, not the app.

## 12 · Production guardrails
- Pin actions to **commit SHAs**, and tools to **checksums**
- Least-privilege CI tokens (`id-token: write` only where you sign)
- **Verify at admission** (Kyverno / Sigstore policy-controller)
- Re-scan SBOMs daily; exceptions need an owner + expiry date

> Notes: Bring it back to the Trivy story: SHA pinning was the control that worked. Atomic credential rotation: rotate everything at once, or assume the attacker kept one.

## 13 · Start Monday
1. Generate an SBOM for your top service
2. Add a Trivy gate on fixable criticals
3. Sign images keyless in CI
4. Verify in one non-prod cluster
5. Pin every action to a SHA

> Notes: Each step is a single PR. Don't boil the ocean.

## 14 · Takeaways / Q&A
**Know what you ship. Scan what you build. Sign what you trust. Verify what you run.**
Thank you · Q&A
youtube.com/@cloudadhar · linkedin.com/in/gangadharure · [QR to repo]

> Notes: Thank SecurityBoat and Darshan. Invite people to star the repo and try it.
