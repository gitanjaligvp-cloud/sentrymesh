FROM python:3.12-slim

ARG KUBECTL_VERSION=v1.31.4
ARG TRIVY_VERSION=0.58.2
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates tar \
    && rm -rf /var/lib/apt/lists/*

# kubectl, Trivy and Kubescape (pinned where a version is published)
RUN curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" \
    && chmod +x /usr/local/bin/kubectl \
    && curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
       | tar -xz -C /usr/local/bin trivy \
    && curl -fsSL https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | /bin/bash

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY sentrymesh ./sentrymesh
COPY fixtures ./fixtures

RUN useradd --create-home sentry && mkdir -p /app/data /app/runtime && chown -R sentry /app
USER sentry

ENV SM_HOST=0.0.0.0 SM_PORT=8000 SM_DB_PATH=/app/data/sentrymesh.db KUBECONFIG=/app/sentrymesh.kubeconfig
EXPOSE 8000
CMD ["python", "-m", "sentrymesh.cli", "serve"]
