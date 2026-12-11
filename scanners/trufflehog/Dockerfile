# FinVault — TruffleHog scanner container

FROM trufflesecurity/trufflehog:3.78.1 AS trufflehog-scanner

LABEL maintainer="Vaibhav Kumar Sahu"
LABEL project="finvault"
LABEL component="scanner-trufflehog"
LABEL description="TruffleHog secret detection scanner for FinVault pipeline"

# TruffleHog scans git commit history for high-entropy strings,
# known API key patterns (AWS, GCP, GitHub tokens), and passwords.
# Using 'git' mode (not 'filesystem') for commit-history based detection.
ENTRYPOINT ["sh", "-c", "\
    trufflehog git \
    file:///scan \
    --json \
    --no-update \
    --no-verification \
    --fail \
    > /output/trufflehog-results.json \
    2>/dev/null \
    ; exit 0 \
    "]

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD trufflehog --version || exit 1
