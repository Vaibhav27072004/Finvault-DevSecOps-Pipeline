#!/usr/bin/env bash
# =============================================================================
# FinVault — Build and export the target container image for scanning
# =============================================================================
# Purpose:
#   Builds the Dockerfile in the target repository and exports it as a
#   tarball that the trivy-image scanner service reads.
#
# Why a tarball:
#   The alternative is mounting /var/run/docker.sock into the scanner so it
#   can pull the image itself. That hands the scanner container control of
#   the host Docker daemon — root-equivalent access — which is an odd thing
#   to grant a tool whose whole job is reducing attack surface. Exporting a
#   tarball keeps the scanner unprivileged and read-only.
#
# Usage:
#   ./scripts/build_target_image.sh [target-repo-path] [output-dir]
#
# Defaults:
#   target-repo-path   ./target-repo
#   output-dir         ./scan-output
# =============================================================================

set -euo pipefail

TARGET_REPO="${1:-./target-repo}"
OUTPUT_DIR="${2:-./scan-output}"
IMAGE_TAG="finvault-target:scan"
TARBALL="${OUTPUT_DIR}/target-image.tar"

# --- Locate the Dockerfile ------------------------------------------------
if [ -f "${TARGET_REPO}/infra/Dockerfile" ]; then
    DOCKERFILE="${TARGET_REPO}/infra/Dockerfile"
elif [ -f "${TARGET_REPO}/Dockerfile" ]; then
    DOCKERFILE="${TARGET_REPO}/Dockerfile"
else
    echo "ERROR: no Dockerfile found in ${TARGET_REPO} or ${TARGET_REPO}/infra" >&2
    echo "       Container image scanning needs an image to scan." >&2
    exit 1
fi

echo "============================================================"
echo "  FinVault - Building target container image"
echo "============================================================"
echo "  Dockerfile:  ${DOCKERFILE}"
echo "  Context:     ${TARGET_REPO}"
echo "  Tag:         ${IMAGE_TAG}"
echo "  Tarball:     ${TARBALL}"
echo "------------------------------------------------------------"

mkdir -p "${OUTPUT_DIR}"

# The target repository is deliberately vulnerable, so a build failure here
# is a build problem, not a finding. Fail loudly rather than scanning a
# stale tarball from a previous run.
docker build \
    --file "${DOCKERFILE}" \
    --tag "${IMAGE_TAG}" \
    "${TARGET_REPO}"

docker save "${IMAGE_TAG}" --output "${TARBALL}"

SIZE=$(du -h "${TARBALL}" | cut -f1)
echo "------------------------------------------------------------"
echo "  Exported ${SIZE} to ${TARBALL}"
echo ""
echo "  Now run the pipeline - the trivy-image service will pick"
echo "  up the tarball automatically:"
echo "    docker compose -f docker-compose.scanners.yml up"
echo "============================================================"
