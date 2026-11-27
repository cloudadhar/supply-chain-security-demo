"""Tiny demo service used to show software supply chain controls.

The app itself is intentionally boring: the interesting part is everything
that happens *around* it (SBOM, scanning, signing, verification).
"""
import os
import platform

from flask import Flask, jsonify

app = Flask(__name__)

BUILD_INFO = {
    "service": "cloudadhar-supply-chain-demo",
    "variant": os.getenv("APP_VARIANT", "unknown"),
    "git_sha": os.getenv("GIT_SHA", "local"),
    "python": platform.python_version(),
}


@app.get("/")
def index():
    return (
        "<h1>Securing the Software Supply Chain</h1>"
        "<p>SBOM &bull; Trivy &bull; Cosign &mdash; SecurityBoat Community Pune</p>"
        f"<pre>{BUILD_INFO}</pre>"
    )


@app.get("/healthz")
def healthz():
    return jsonify(status="ok", **BUILD_INFO)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8080")))
