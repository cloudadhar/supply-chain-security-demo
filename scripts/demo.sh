#!/usr/bin/env bash
# Full stage demo: BEFORE (vulnerable) vs AFTER (secure), then the report.
#   DEMO_PAUSE=1 ./scripts/demo.sh    -> waits for <Enter> before each command
#   OFFLINE=1    ./scripts/demo.sh    -> no public Sigstore needed
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
export PATH="$DIR/../bin:$PATH"

"$DIR/01-registry.sh"

# ---- ACT 1: the image we all have ------------------------------------------
export VARIANT=vulnerable
"$DIR/02-build.sh"
"$DIR/03-sbom.sh"
"$DIR/04-scan.sh"          # gate FAILS here -> we do not sign
"$DIR/05-sign.sh" || true  # shows the refusal

# ---- ACT 2: same app, hardened supply chain --------------------------------
export VARIANT=secure
"$DIR/02-build.sh"
"$DIR/03-sbom.sh"
"$DIR/04-scan.sh"
"$DIR/05-sign.sh"
"$DIR/06-verify.sh"        # verify + tamper test

# ---- ACT 3: the evidence ---------------------------------------------------
python3 "$DIR/../report/build_report.py"
echo
echo "Open the report:  reports/index.html"
