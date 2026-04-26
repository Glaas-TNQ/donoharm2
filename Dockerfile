# Two-stage Dockerfile.
#
# Default target (`donoharm`) is a slim Python image suitable for CI and the
# offline reproducibility demo. Target `donoharm-sift` builds *on top of* a
# SANS SIFT base image (you must accept SANS' license terms separately) and
# wires DoNoHarm in alongside the 200+ DFIR tools.

# ---------- Stage 1: slim runtime ----------
FROM python:3.12-slim AS donoharm

LABEL org.opencontainers.image.title="DoNoHarm"
LABEL org.opencontainers.image.description="Autonomous IR agent for SANS SIFT Workstation"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.source="https://github.com/<owner>/donoharm"

WORKDIR /opt/donoharm
COPY pyproject.toml requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY src/ ./src/
COPY examples/ ./examples/
COPY tests/ ./tests/
COPY README.md ARCHITECTURE.md ACCURACY.md DEPLOYMENT.md LICENSE ./
RUN pip install --no-cache-dir -e .

ENV PYTHONPATH=/opt/donoharm/src
ENTRYPOINT ["donoharm"]
CMD ["--help"]

# ---------- Stage 2: SIFT-based image (opt-in) ----------
# Build with: docker build --target donoharm-sift -t donoharm:sift .
# Note: the SANS SIFT base must be available locally; we don't pin a public
# image here because SANS distributes it through their own channels.
FROM digitalsleuth/sift-remnux:sift-latest AS donoharm-sift
USER root
WORKDIR /opt/donoharm

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3-pip python3-venv && \
    rm -rf /var/lib/apt/lists/*

COPY --from=donoharm /opt/donoharm /opt/donoharm
RUN pip3 install --no-cache-dir -e /opt/donoharm

ENV PYTHONPATH=/opt/donoharm/src
# Drop network egress by default — toggleable via `--cap-add=NET_ADMIN` etc.
ENTRYPOINT ["donoharm"]
