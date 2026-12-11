# Lab victim: Ubuntu 24.04 with sshd + vsftpd + nginx + the CyberTron agent (built from ../../agent).
# Build context is the repository root; victim.Dockerfile.dockerignore keeps it to agent/ + lab files.
# test_v2: masscan for the "infected device" Telnet sweep (always pinned to the lab NIC and the lab
# router's MAC); /lab/login_services.py (Telnet :23, IMAP :143, web admin :8081) is started on demand
# by the harness, so the dev/test scenarios see the same open ports as before.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       openssh-server vsftpd nginx python3 python3-venv libpcap0.8 curl iproute2 ca-certificates procps \
       masscan \
    && rm -rf /var/lib/apt/lists/*

# Deliberately weak lab-only credential (it is in benchmark/lab/scripts/passwords.txt so the
# brute-force scenarios - SSH and FTP - can find it). This container is only reachable on the isolated lab network.
RUN useradd -m -s /bin/bash labuser && echo 'labuser:sunshine' | chpasswd \
    && mkdir -p /run/sshd \
    && printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\nPermitRootLogin no\nUseDNS no\nMaxStartups 100:30:200\nMaxAuthTries 3\n' \
       > /etc/ssh/sshd_config.d/10-lab.conf \
    && mkdir -p /var/run/vsftpd/empty \
    && printf 'listen=YES\nlisten_ipv6=NO\nbackground=YES\nanonymous_enable=NO\nlocal_enable=YES\nwrite_enable=NO\npam_service_name=vsftpd\nseccomp_sandbox=NO\nsecure_chroot_dir=/var/run/vsftpd/empty\npasv_enable=YES\npasv_min_port=30000\npasv_max_port=30020\nmax_login_fails=3\ndelay_failed_login=1\nmax_clients=50\nmax_per_ip=20\n' \
       > /etc/vsftpd.conf

COPY benchmark/lab/victim/site/ /var/www/html/
RUN head -c 2000000 /dev/urandom > /var/www/html/video.bin  # a 'large' download for benign_web

COPY agent/pyproject.toml agent/README.md /src/agent/
COPY agent/cybertron_agent /src/agent/cybertron_agent
RUN python3 -m venv /opt/cybertron/venv \
    && /opt/cybertron/venv/bin/pip install "/src/agent[capture]" \
    && ln -s /opt/cybertron/venv/bin/cybertron-agent /usr/local/bin/cybertron-agent \
    && mkdir -p /etc/cybertron /var/lib/cybertron

COPY benchmark/lab/victim/entrypoint.sh /usr/local/bin/lab-entrypoint
RUN chmod +x /usr/local/bin/lab-entrypoint
ENTRYPOINT ["/usr/local/bin/lab-entrypoint"]
