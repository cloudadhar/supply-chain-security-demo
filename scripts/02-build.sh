#!/usr/bin/env bash
# STEP 1 - BUILD: build the image, push it, and record its DIGEST.
source "$(dirname "$0")/lib.sh"
need docker

if [[ "$VARIANT" == "vulnerable" ]]; then DOCKERFILE=Dockerfile.vulnerable; else DOCKERFILE=Dockerfile; fi

banner "BUILD  ($VARIANT)  →  $IMAGE"
run docker build -f "$ROOT/$DOCKERFILE" -t "$IMAGE" \
  --build-arg BUILDKIT_INLINE_CACHE=1 "$ROOT"
run docker push -q "$IMAGE"

# The digest is the only reference we trust from here on.
ref="$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$IMAGE" \
       | grep "^${REGISTRY}/${IMAGE_NAME}@" | head -1)"
[[ -n "$ref" ]] || { fail "could not resolve pushed digest"; exit 1; }
echo "$ref" > "$OUT/image-ref.txt"
docker image inspect "$IMAGE" --format '{{.Size}}' > "$OUT/image-size.txt"
ok "image digest: ${ref#*@}"
echo "   saved to reports/$VARIANT/image-ref.txt"
