# syntax=docker/dockerfile:1
# "AFTER" image - same app, hardened build.
#  - current, slim base image (pin it by digest: `make pin-base` prints it)
#  - multi-stage: build tools never reach the runtime image
#  - patched, pinned dependencies
#  - non-root user + healthcheck
ARG BASE_IMAGE=python:3.13-slim

FROM ${BASE_IMAGE} AS build
WORKDIR /app
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY app/requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -r requirements.txt

FROM ${BASE_IMAGE}
LABEL org.opencontainers.image.source="https://github.com/cloudadhar/supply-chain-security-demo" \
      org.opencontainers.image.description="SBOM + Trivy + Cosign demo (SecurityBoat Pune, Nov 2026)"
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_VARIANT=secure
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser
WORKDIR /app
COPY --from=build /opt/venv /opt/venv
COPY app/app.py .
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)"
CMD ["gunicorn", "-b", "0.0.0.0:8080", "app:app"]
