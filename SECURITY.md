# Política de seguridad

## Cómo reportar una vulnerabilidad

No abras una issue pública. Usa el reporte privado de GitHub: pestaña **Security** del repositorio → **Report a vulnerability**.

Incluye la versión o el commit, los pasos para reproducirla y el impacto que observaste. No incluyas datos reales de una organización.

## Qué nos interesa especialmente

SOC Agent procesa datos hostiles (logs, correos, PCAP, respuestas de proveedores externos), así que tratamos como vulnerabilidad cualquier forma de:

- Hacer que el agente ejecute una acción no permitida o una herramienta no registrada, incluida la inyección de instrucciones dentro de los datos.
- Leer archivos fuera del caso o enviar datos del caso a un destino externo sin la autorización de la política.
- Alterar el Evidence Ledger, los artefactos o un reporte aprobado sin que `soc verify` lo detecte.
- Escapar del sandbox de análisis de PCAP o de plantillas.
- Exponer secretos (claves de API, claves de firma) en logs, reportes o el repositorio.

## Versiones soportadas

El proyecto está en desarrollo previo a v0.1.0. Solo se corrige la rama `main`.
