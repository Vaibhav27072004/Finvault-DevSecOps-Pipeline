# FinVault — Semgrep scanner container

FROM python:3.11-slim AS semgrep-scanner

LABEL maintainer="Vaibhav Kumar Sahu"
LABEL project="finvault"
LABEL component="scanner-semgrep"
LABEL description="Semgrep SAST scanner for FinVault pipeline"

# Pinned so that a re-run scans with the same rules and database.
ARG SEMGREP_VERSION=1.75.0

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        git \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir semgrep==${SEMGREP_VERSION}

RUN groupadd -r scanner && useradd -r -g scanner -m scanner

COPY config/ /opt/finvault/semgrep/config/

RUN mkdir -p /output && chown scanner:scanner /output

WORKDIR /scan

USER scanner

# Scans the /scan directory and outputs SARIF to /output
ENTRYPOINT ["sh", "-c", "\
    semgrep scan \
        --config /opt/finvault/semgrep/config/semgrep-rules.yml \
        --sarif \
        --output /output/semgrep-results.sarif \
        --metrics off \
        --timeout 300 \
        --max-target-bytes 1000000 \
        /scan \
    || true \
"]

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD semgrep --version || exit 1
