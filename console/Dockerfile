# CyberTron console image (api + worker share it).
# Build context MUST be the repository root:
#   docker build -f console/Dockerfile -t cybertron-console .

# ---- stage 1: package the agent for /install.sh and /downloads ------------------------
FROM python:3.12-slim AS agent-dist
WORKDIR /build
COPY agent/ ./agent/
RUN set -eux; \
    mkdir -p /srv/agent-dist; \
    find agent -depth \( -name '__pycache__' -o -name '.pytest_cache' -o -name '.ruff_cache' \
        -o -name '.venv' -o -name '*.egg-info' -o -name 'tests' -o -name '.mypy_cache' \) \
        -exec rm -rf {} +; \
    find agent -name '*.pyc' -delete; \
    tar --owner=0 --group=0 --numeric-owner -czf /srv/agent-dist/cybertron-agent.tar.gz agent; \
    cp agent/install.sh /srv/agent-dist/install.sh; \
    cp agent/install.ps1 /srv/agent-dist/install.ps1; \
    chmod 0644 /srv/agent-dist/*

# ---- stage 2: runtime ----------------------------------------------------------------
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AGENT_DIST_DIR=/srv/agent-dist \
    MODEL_DIR=/srv/models

RUN groupadd --system --gid 10001 cybertron \
 && useradd --system --uid 10001 --gid cybertron --home-dir /app --shell /usr/sbin/nologin cybertron

# libgomp1: OpenMP runtime needed by xgboost (and scikit-learn) wheels.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgomp1 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY console/requirements.txt ./requirements.txt
RUN pip install -r requirements.txt

# Shared feature space (cybertron_ml.features). --no-deps: numpy is pinned by requirements.txt.
COPY ml/pyproject.toml ml/README.md /tmp/ml/
COPY ml/cybertron_ml /tmp/ml/cybertron_ml
RUN pip install --no-deps /tmp/ml \
 && rm -rf /tmp/ml \
 && python -c "import cybertron_ml.features as f; assert len(f.FEATURES) == 42"

COPY console/alembic.ini ./alembic.ini
COPY console/alembic ./alembic
COPY console/app ./app
COPY console/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY --from=agent-dist /srv/agent-dist /srv/agent-dist
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh && mkdir -p /srv/models

USER cybertron
EXPOSE 8000
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["api"]
