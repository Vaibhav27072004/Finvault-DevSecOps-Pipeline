# FinVault — OWASP Dependency-Check scanner container
#          in third-party libraries and dependencies

FROM owasp/dependency-check:10.0.3 AS owasp-dc-scanner

LABEL maintainer="Vaibhav Kumar Sahu"
LABEL project="finvault"
LABEL component="scanner-owasp-dc"
LABEL description="OWASP Dependency-Check SCA scanner for FinVault pipeline"

# Suppressions for CVEs already assessed as not applicable here.
COPY config/owasp-dc-suppression.xml /opt/finvault/owasp-dc/suppression.xml

WORKDIR /scan

# Scans /scan directory for dependency manifests and outputs JSON
# NVD_API_KEY is optional. When present it is passed through as
# --nvdApiKey, which reduces the NVD update from well over an hour to a
# few minutes. ${VAR:+...} expands to nothing when the variable is unset,
# so the command stays valid either way.
ENTRYPOINT ["sh", "-c", "\
    /usr/share/dependency-check/bin/dependency-check.sh \
    --scan /scan \
    --out /output \
    --format JSON \
    --format HTML \
    --project 'FinVault-Target' \
    --suppression /opt/finvault/owasp-dc/suppression.xml \
    --failOnCVSS 11 \
    --enableExperimental \
    --disableRetireJS \
    ${NVD_API_KEY:+--nvdApiKey \"$NVD_API_KEY\"} \
    || true \
    "]

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD /usr/share/dependency-check/bin/dependency-check.sh --version || exit 1
