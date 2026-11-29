# Python 3.12 on Debian 13 (trixie): a Build gets Python 3.12 and Debian
# security fixes, never a new Python or Debian release by surprise.
FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-client \
    && rm -rf /var/lib/apt/lists/*

# For the guided setup's one password login to the router (setup.py): ssh
# never reads a password from a pipe, so it asks this program, which prints
# the password setup handed to that one ssh run and nothing else. It lives
# in the image because /tmp can't run programs.
RUN printf '#!/bin/sh\nprintf "%%s\\n" "$DASHBOARD_SETUP_PASSWORD"\n' > /usr/local/bin/dashboard-askpass \
    && chmod 755 /usr/local/bin/dashboard-askpass

WORKDIR /app

COPY requirements.txt /tmp/requirements.txt

RUN pip install \
    --no-cache-dir \
    -r /tmp/requirements.txt

# The program, the startup script and the router's read-only filter are
# built in, so the ready-made image (compose.yaml) needs nothing from the
# folder but this copy's own config, data and logs. compose.build.yaml
# mounts the folder's copies over them instead, for changing the code.
# Keep start-dashboard.sh and router/ saved with Unix (LF) line endings.
COPY app/ /app/
COPY start-dashboard.sh /start-dashboard.sh
COPY router/ /router/

LABEL org.opencontainers.image.source="https://github.com/eibensl/firewalla-dashboard" \
      org.opencontainers.image.description="Firewalla Dashboard: a read-only home-network dashboard for a Firewalla router" \
      org.opencontainers.image.licenses="MIT"

CMD ["/bin/sh", "/start-dashboard.sh"]