FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN useradd --create-home --uid 10001 soc

WORKDIR /opt/soc-agent
COPY pyproject.toml LICENSE NOTICE ./
COPY soc_agent ./soc_agent
RUN pip install --no-cache-dir . && rm -rf /opt/soc-agent/soc_agent

USER soc
WORKDIR /home/soc
# Existen en la imagen para que el volumen del almacén herede el dueño soc.
RUN mkdir artifacts entrada && mkdir -p -m 0700 pcap/inbox pcap/outbox
