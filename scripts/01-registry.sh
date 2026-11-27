#!/usr/bin/env bash
# Start a local OCI registry so the whole demo runs on your laptop
# (no Docker Hub / GHCR login, no venue Wi-Fi dependency).
source "$(dirname "$0")/lib.sh"
need docker

if docker ps --format '{{.Names}}' | grep -qx demo-registry; then
  ok "local registry already running on localhost:5000"
  exit 0
fi
docker rm -f demo-registry >/dev/null 2>&1 || true
run docker run -d --restart unless-stopped -p 5000:5000 --name demo-registry registry:3
sleep 1
curl -sf http://localhost:5000/v2/ >/dev/null && ok "registry up: http://localhost:5000"
