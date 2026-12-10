# CyberTron agent container image.
# Packet capture requires CAP_NET_RAW/CAP_NET_ADMIN and the host network namespace, so the
# process runs as root *inside* the container; run it with:
#   docker run -d --name cybertron-agent --network host --cap-add NET_RAW --cap-add NET_ADMIN \
#     -v /etc/cybertron:/etc/cybertron -v /var/lib/cybertron:/var/lib/cybertron cybertron-agent
# Only those two capabilities are added (no --privileged).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends libpcap0.8 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY pyproject.toml README.md ./
COPY cybertron_agent ./cybertron_agent
RUN pip install ".[capture]" && rm -rf /src

VOLUME ["/etc/cybertron", "/var/lib/cybertron"]
ENTRYPOINT ["cybertron-agent"]
CMD ["run", "--config", "/etc/cybertron/agent.json"]
