# Red-team agent — Kali base + curated toolchain + Strands agent runtime
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_BREAK_SYSTEM_PACKAGES=1

# --- Curated offensive toolchain (add more from Kali repos as needed) ---
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-venv \
        nmap \
        sqlmap \
        nikto \
        hydra \
        gobuster \
        dirb \
        whatweb \
        wfuzz \
        netcat-traditional \
        dnsutils \
        whois \
        curl wget \
        openssl \
        iputils-ping \
        net-tools \
        jq \
        git \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/redteam-agent

# Install Python deps first for better layer caching
COPY requirements.txt ./
RUN pip3 install --no-cache-dir -r requirements.txt

# Headless Chromium for the screenshot tool (evidence capture). --with-deps
# pulls the required system libraries so Chromium runs in the container.
RUN playwright install --with-deps chromium

# Install the agent package
COPY pyproject.toml ./
COPY src ./src
RUN pip3 install --no-cache-dir -e .

# Wordlists commonly referenced by gobuster/dirb/wfuzz (installed via seclists is large;
# ship a small built-in one and let users mount SecLists at /usr/share/seclists if desired)
COPY config ./config

# Engagement output (mount a volume here to persist logs/findings on the host)
RUN mkdir -p /engagements
VOLUME ["/engagements"]

ENV REDTEAM_SCOPE_FILE=/opt/redteam-agent/config/scope.yaml \
    REDTEAM_ENGAGEMENTS_DIR=/engagements

ENTRYPOINT ["redteam"]
CMD ["cli"]
