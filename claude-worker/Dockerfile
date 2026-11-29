# Claude worker: Python and Anthropic's own Python library (pinned), nothing
# else, and its script (worker.py). compose.build.yaml mounts the folder's
# worker.py over it, for changing the code.
# Python 3.12 on Debian 13 (trixie), like the dashboard: a Build gets
# Debian security fixes, never a new Python or Debian release by surprise.
FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

WORKDIR /worker
COPY worker.py /worker/worker.py

LABEL org.opencontainers.image.source="https://github.com/eibensl/firewalla-dashboard" \
      org.opencontainers.image.description="Firewalla Dashboard's Claude worker (Ask Claude, with your own API key)" \
      org.opencontainers.image.licenses="MIT"

CMD ["python", "/worker/worker.py"]
