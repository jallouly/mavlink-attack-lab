# Shared image for gcs, attacker, sniffer
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump iproute2 \
      && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pymavlink
WORKDIR /lab
