# FinVault — Trivy scanner container

FROM aquasec/trivy:0.52.2 AS trivy-scanner

LABEL maintainer="Vaibhav Kumar Sahu"
LABEL project="finvault"
LABEL component="scanner-trivy"
LABEL description="Trivy container/dependency scanner for FinVault pipeline"

COPY config/trivy.yaml /opt/finvault/trivy/trivy.yaml

WORKDIR /scan

# Note: First run will download the vulnerability DB (~50MB).
#       Subsequent runs use the cached DB from the Docker volume.
ENTRYPOINT ["sh", "-c", "\
    trivy fs \
        --config /opt/finvault/trivy/trivy.yaml \
        --format json \
        --output /output/trivy-results.json \
        --severity CRITICAL,HIGH,MEDIUM,LOW \
        --scanners vuln,secret,misconfig \
        --timeout 20m \
        /scan \
    || true \
"]

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD trivy --version || exit 1
