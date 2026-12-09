FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp LC_ALL=C

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir 'pydantic>=2.11,<3' \
    && install -d -o 10001 -g 10001 -m 0700 /home/soc/pcap/inbox /home/soc/pcap/outbox

WORKDIR /opt/soc-agent
COPY soc_agent/pcap ./soc_agent/pcap

USER 10001:10001
ENTRYPOINT ["python", "-m", "soc_agent.pcap.worker"]
