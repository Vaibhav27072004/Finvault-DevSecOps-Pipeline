# FinVault — Checkov scanner container

FROM python:3.11-slim AS checkov-scanner

LABEL maintainer="Vaibhav Kumar Sahu"
LABEL project="finvault"
LABEL component="scanner-checkov"
LABEL description="Checkov IaC scanner for FinVault pipeline"

# Pinned so that a re-run scans with the same rules and database.
ARG CHECKOV_VERSION=3.2.145

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        git \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir checkov==${CHECKOV_VERSION}

RUN groupadd -r scanner && useradd -r -g scanner -m scanner

COPY config/ /opt/finvault/checkov/config/

RUN mkdir -p /output && chown scanner:scanner /output

WORKDIR /scan

USER scanner

ENTRYPOINT ["sh", "-c", "\
    checkov \
        --directory /scan \
        --config-file /opt/finvault/checkov/config/checkov-config.yml \
        --output json \
        --output-file-path /output/ \
        --soft-fail \
        --compact \
        --quiet \
    || true \
"]

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD checkov --version || exit 1
