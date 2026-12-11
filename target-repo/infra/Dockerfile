# =============================================================================
# FinVault — Sample Vulnerable Dockerfile
# =============================================================================
# ⚠️  THIS FILE IS INTENTIONALLY VULNERABLE FOR TESTING PURPOSES.
# =============================================================================

# ⚠️ VULNERABLE: Using 'latest' tag — non-reproducible builds
FROM python:latest

# ⚠️ VULNERABLE: Running as root (no USER directive)
# ⚠️ VULNERABLE: No HEALTHCHECK defined

# Install dependencies
COPY requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt

# Copy application code
COPY src/ /app/src/

WORKDIR /app

# ⚠️ VULNERABLE: Exposing debug mode in production
ENV FLASK_DEBUG=1
ENV FLASK_ENV=development

# ⚠️ VULNERABLE: Running on all interfaces with debug mode
CMD ["python", "src/payment_api.py"]
