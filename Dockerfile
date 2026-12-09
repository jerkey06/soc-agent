FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN useradd --create-home --uid 10001 vigil

WORKDIR /opt/vigil
COPY pyproject.toml LICENSE NOTICE ./
COPY vigil_investigate ./vigil_investigate
RUN pip install --no-cache-dir . && rm -rf /opt/vigil/vigil_investigate

USER vigil
WORKDIR /home/vigil
# Existen en la imagen para que el volumen del almacén herede el dueño vigil.
RUN mkdir artifacts entrada && mkdir -p -m 0700 pcap/inbox pcap/outbox
