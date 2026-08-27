# oss4oss — FastAPI + CLI + Syft/Grype/Trivy/osv-scanner
FROM python:3.12-slim

ARG SYFT_VERSION=1.49.0
ARG GRYPE_VERSION=0.116.0
ARG TRIVY_VERSION=0.72.0
ARG OSV_VERSION=2.4.0

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git tar nodejs npm \
    && rm -rf /var/lib/apt/lists/*

# Syft
RUN curl -sSfL \
      "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
      | tar -xz -C /usr/local/bin syft

# Grype
RUN curl -sSfL \
      "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" \
      | tar -xz -C /usr/local/bin grype

# Trivy
RUN curl -sSfL \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
      | tar -xz -C /usr/local/bin trivy

# osv-scanner
RUN curl -sSfL \
      -o /usr/local/bin/osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_amd64" \
    && chmod +x /usr/local/bin/osv-scanner

WORKDIR /app

COPY requirements.txt pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir -e .

ENV OSS4OSS_DATA=/app/data \
    OSS4OSS_WORKSPACE=/app/workspace \
    OSS4OSS_RAW=/app/raw \
    OSS4OSS_BIN=/usr/local/bin \
    PYTHONUNBUFFERED=1

RUN mkdir -p /app/data /app/workspace /app/raw

EXPOSE 8000
CMD ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
