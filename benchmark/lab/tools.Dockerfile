# Attacker / benign-client toolbox for the CyberTron lab (never used outside the lab network).
FROM debian:bookworm-slim
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       nmap hydra hping3 curl python3 dnsutils sshpass openssh-client iproute2 \
       apache2-utils ca-certificates procps \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
