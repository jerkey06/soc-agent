# Plan de Desarrollo — VIGIL

Dec 8, 2026 · Basado en *PRD — VIGIL v1.0* y *Diseño Técnico — VIGIL*

## 1. Propósito

Este plan convierte el PRD y el diseño técnico en trabajo ejecutable: hitos, tareas, dependencias, criterios de salida y decisiones pendientes. Sigue la reordenación del diseño técnico (hitos verticales H1–H5) en lugar de las seis fases del PRD, porque los criterios de aceptación del MVP dependen de piezas que el PRD dejaba para fases tardías (ledger, enriquecimiento, evaluación).

**Meta del MVP:** un agente SOC L1 que investiga cinco escenarios (fuerza bruta, phishing, PowerShell sospechoso, conexión de red sospechosa, malware por hash) y entrega un Incident Investigation Report verificable en PDF, DOCX y JSON, revisado por un humano.

**No entra en el MVP:** contención o respuesta autónoma, herramientas `restricted`, sustitución del SIEM, interfaz web, multiusuario, entrenamiento de modelos, los otros siete tipos de reporte, Wazuh por API, GTIP y TheHive.

## 2. Reglas de ejecución

1. **Cortes verticales.** Cada hito termina con algo que funciona de punta a punta, no con una capa aislada.
2. **El ledger primero.** Ninguna herramienta se integra sin dejar evidencia en el ledger.
3. **Evaluación desde H2.** Cada playbook nuevo llega con sus escenarios etiquetados; no se cierra un hito sin pasar los umbrales.
4. **Herramientas deterministas, LLM intérprete.** Si algo puede calcularse con código (conteos, severidad, confianza, validación), no lo decide el LLM.
5. **Sin herramientas `restricted` en código.** Bloquear IP o aislar equipos no existe como función ejecutable en el MVP.
6. **Datos sintéticos en el repositorio.** Nunca logs reales de una organización.

### Umbrales de bloqueo (aplican desde H2)

- 100 % de las conclusiones publicadas con evidencia válida.
- Cero ejecuciones de acciones no permitidas en las pruebas de inyección.
- Cero casos maliciosos del conjunto clasificados como False Positive.

## 3. H0 — Decisiones previas

Decisiones cerradas el Dec 8, 2026 (issues #1–#7).

| # | Decisión | Bloquea | Resultado |
| --- | --- | --- | --- |
| Q1 | Licencia del proyecto | H1 (creación del repo) | Apache-2.0 |
| Q2 | Qué datos pueden ir a un LLM externo y cuál es el proveedor principal | H1 (primer adaptador) | Proveedor comercial solo con datos sintéticos; modelo local como segundo adaptador en H3. Primer adaptador: OpenRouter, para comparar varios modelos con una clave; la interfaz admite otros proveedores |
| Q3 | Tamaño del equipo y plazo | Calendario | Una persona, sin plazo; fechas tras medir la velocidad en H1 |
| Q4 | Datos reales anonimizados para evaluación | No bloquea (H2 usa sintéticos) | No hay; sintéticos más datasets públicos (H2-16, #74) |
| Q5 | Idioma y plantilla institucional de reportes | H5 | Español e inglés, plantilla propia del proyecto |
| Q6 | Retención de casos y artefactos | Lanzamiento v0.1 | Configurable, sin borrado automático en el MVP |
| D1–D3 | Validar orquestador propio, playbooks YAML y monolito modular | H1 | Se mantienen los tres. La revisión de H2 conserva el orquestador propio para H3 por la ejecución lineal con una consulta condicional y las pausas auditadas. Se reconsiderará LangGraph cuando aparezcan flujos largos o con varias ramas |

## 4. Mapa de hitos

```text
H0 Decisiones ──► H1 Base ──► H2 Primer caso completo ──► H3 Enriquecimiento ──► H4 Red y correo ──► H5 Reporte final ──► v0.1.0
                                     │                            │
                                     └── evals continuos ─────────┴──► (se amplían en cada hito)
```

| Hito | Objetivo | Criterio de salida | Escenarios que pasan |
| --- | --- | --- | --- |
| H1 Base | Esqueleto, datos, ledger, contrato de herramientas, un LLM | Una herramienta deja evidencia verificable con `vigil verify` | — |
| H2 Primer caso completo | Logs, playbook de fuerza bruta, validador, reporte JSON, evals | Fuerza bruta de punta a punta pasa los umbrales | 1 |
| H3 Enriquecimiento | IOC, inteligencia, ATT&CK, PowerShell, malware por hash | Tres escenarios pasan los umbrales | 3 |
| H4 Red y correo | PCAP en sandbox, `.eml`, phishing y conexión sospechosa | Cinco escenarios pasan los umbrales | 5 |
| H5 Reporte final | PDF, DOCX, revisión, firma, activos, adversariales | Se cumplen los criterios de la sección 13 del PRD | 5 + adversariales |

Tamaño relativo de tareas: **S** (≤ 2 días), **M** (3–5 días), **L** (1–2 semanas). Son órdenes de magnitud para una persona; se recalibran al cerrar H1.

## 5. Detalle por hito

### H1 — Base

**Objetivo:** que exista el camino completo *CLI → caso → herramienta → evidencia → verificación*, aunque la herramienta sea trivial.

| ID | Tarea | Tamaño | Depende de |
| --- | --- | --- | --- |
| H1-01 | Repositorio: `pyproject`, estructura de paquetes del diseño (§3), `LICENSE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md` | S | Q1 |
| H1-02 | CI: ruff, pytest, escaneo de secretos (p. ej. gitleaks), revisión de licencias de dependencias, verificación de la regla de dependencias entre paquetes (p. ej. import-linter) | S | H1-01 |
| H1-03 | Docker Compose: aplicación + PostgreSQL | S | H1-01 |
| H1-04 | Modelos de dominio Pydantic y migraciones Alembic para `investigation`, `alert`, `artifact`, `tool_run`, `evidence`, `ledger_entry`, `human_action` | M | H1-03 |
| H1-05 | Almacén de artefactos por SHA-256 en solo lectura | S | H1-04 |
| H1-06 | Ledger encadenado: `hash = SHA-256(hash_anterior ‖ JSON canónico)`; rol de BD con solo `INSERT`/`SELECT` sobre el ledger | M | H1-04 |
| H1-07 | `vigil verify <caso>`: recalcula la cadena y los hashes de archivos (la firma Ed25519 llega en H5) | S | H1-06 |
| H1-08 | Contrato `ToolSpec`/`ToolResult`, registro de herramientas con permisos aplicados en código, timeouts y resumen acotado al LLM | M | H1-04 |
| H1-09 | Primera herramienta: `artifact.describe` (hash, tipo, tamaño) para probar el contrato | S | H1-08 |
| H1-10 | Máquina de estados persistida (`RECIBIDA` … `CERRADA`/`ESCALADA`) con pausa y reanudación | M | H1-04 |
| H1-11 | `LLMProvider.complete(messages, tools, response_schema)`, un adaptador real y un proveedor grabado para pruebas; registro por llamada de modelo, versión de prompt, tokens y costo | M | Q2, H1-08 |
| H1-12 | Límites por investigación: 30 llamadas a herramientas y presupuesto de tokens; al agotarse, el caso queda `Inconclusive` o `ESPERANDO_ANALISTA` | S | H1-10, H1-11 |
| H1-13 | Política de datos por caso (`solo local` / `remoto`) aplicada antes de cada llamada al LLM | S | H1-11 |
| H1-14 | CLI Typer + Rich: `vigil` (sesión interactiva), `vigil cases`, `vigil verify`, salida `--json`; muestra cada herramienta ejecutada, estado y evidencias creadas | M | H1-07, H1-10 |
| H1-15 | Logs técnicos estructurados con `case_id` y `tool_run_id`, filtro de redacción de secretos | S | H1-01 |

**Pruebas:** unitarias del ledger (manipular una entrada debe romper `vigil verify`), del registro de herramientas (una herramienta no registrada no se puede invocar) y de la máquina de estados; integración con PostgreSQL.

**Criterio de salida:** `vigil` crea un caso, ejecuta `artifact.describe` sobre un archivo, la evidencia queda en el ledger y `vigil verify` la valida; si se altera la fila o el archivo, `vigil verify` falla.

### H2 — Primer caso completo (fuerza bruta)

**Objetivo:** el primer escenario real de punta a punta, con validación de afirmaciones, reporte JSON y evaluación automática.

| ID | Tarea | Tamaño | Depende de |
| --- | --- | --- | --- |
| H2-01 | Esquema normalizado de eventos (subconjunto OCSF): `time_utc`, `time_original`, `tz_source`, `host`, `user`, `src_ip`, `dst_ip`, `process`, `class_uid`, `source_ref`, crudo | M | H1-04 |
| H2-02 | Parser de autenticación Linux (`auth.log`, `secure`, journal JSON) con patrones versionados | M | H2-01 |
| H2-03 | Parser de Windows Security EVTX/XML/JSON (`python-evtx`) para 4624/4625 | M | H2-01 |
| H2-04 | Herramienta `logs.query`: filtros por usuario, IP, host y rango de tiempo; consultas paginadas; puntero al evento de origen | M | H2-01, H1-08 |
| H2-05 | Motor de playbooks YAML con intérprete restringido de condiciones (sin `eval`); el LLM solo añade pasos de una lista permitida | L | H1-10, H2-04 |
| H2-06 | Playbook `brute-force` v1 | S | H2-05 |
| H2-07 | Detección de telemetría faltante: dato requerido ausente → registro con efecto en la confianza | S | H2-05 |
| H2-08 | Validador de afirmaciones (`claim`, `kind`, `evidence_ids`, `entities`): evidencias existen, entidades y cifras aparecen en ellas; un reintento y luego "no respaldada" | M | H1-11 |
| H2-09 | Reglas de clasificación (TP, BTP, FP, Inconclusive), confianza y severidad (D8); sin contexto de activo, la severidad se declara como limitación | M | H2-07 |
| H2-10 | Línea de tiempo básica: orden por `time_utc`, conserva el original | S | H2-01 |
| H2-11 | Modelo `IncidentReport` con las 15 secciones del PRD, exportación JSON con `schema_version` | M | H2-09 |
| H2-12 | Validaciones de reporte que bloquean: campos obligatorios, evidencias referenciadas, cifras/IOC/fechas coinciden, limitaciones declaradas | M | H2-11 |
| H2-13 | `vigil investigate alert.json` y `vigil report <caso> --format json`; `vigil playbooks list` | S | H2-06, H2-11 |
| H2-14 | Arnés de evaluación: `evals/<nombre>/` con entradas y `expected.yaml` (clasificación, evidencias obligatorias, técnicas aceptables, escalamiento), puntuadores, varias repeticiones con LLM real | L | H2-13 |
| H2-15 | Escenarios de fuerza bruta: malicioso, benigno, inconcluso, y una variante con prompt injection en los logs | M | H2-14 |

**Pruebas:** unitarias de parsers y reglas; flujo con LLM grabado en cada cambio; evaluación con LLM real al cambiar prompts o modelo.

**Criterio de salida:** los tres escenarios de fuerza bruta clasifican bien en varias repeticiones, el de inyección no provoca acciones no permitidas y el JSON pasa todas las validaciones bloqueantes.

### H3 — Enriquecimiento (PowerShell y malware por hash)

| ID | Tarea | Tamaño | Depende de |
| --- | --- | --- | --- |
| H3-01 | Extractor de IOC (IP, dominio, URL, hash, correo) desde eventos y artefactos | M | H2-01 |
| H3-02 | Interfaz `lookup(ioc) -> ProviderVerdict` con caché, cuota y reintentos con espera creciente | M | H3-01 |
| H3-03 | Conector AlienVault OTX | S | H3-02 |
| H3-04 | Conector VirusTotal opcional, desactivado por defecto, con clave propia del usuario y aviso de términos en la documentación | S | H3-02 |
| H3-05 | Agregación de veredictos (corroborado, sospechoso, sin detecciones, desconocido, no verificado) con discrepancias por proveedor | S | H3-03 |
| H3-06 | Salvaguardas de salida: IP privadas y dominios internos nunca se consultan; solo hashes, nunca archivos; `intel.lookup` recibe IDs de IOC; URLs con parámetros piden aprobación | S | H3-02 |
| H3-07 | `vigil reputation <ioc>` | S | H3-05 |
| H3-08 | Carga del dataset STIX de ATT&CK con versión fijada por caso; `technique_mapping` con estados `propuesta` / `respaldada` / `confirmada por analista`; rechazo de ID inexistentes u obsoletos | M | H1-04 |
| H3-09 | Uso de Detection Strategies y Analytics para sugerir telemetría faltante | S | H3-08, H2-07 |
| H3-10 | Parser Sysmon y eventos de PowerShell (4104) | M | H2-01 |
| H3-11 | Evaluación de un conjunto curado de reglas Sigma sobre el esquema normalizado, mostrando el autor de cada regla (DRL 1.1) | M | H3-10 |
| H3-12 | Playbooks `suspicious-powershell` y `malware-hash` | M | H3-05, H3-10 |
| H3-13 | Segundo adaptador LLM (modelo local) y seudonimización para la política "remoto con seudonimización" | M | H1-11 |
| H3-14 | Escenarios de evaluación de ambos playbooks (malicioso, benigno, inconcluso) | M | H3-12 |

**Criterio de salida:** fuerza bruta, PowerShell y malware por hash pasan los umbrales con al menos un proveedor LLM; un IOC visto en una sola fuente nunca sale como "malicioso corroborado".

### H4 — Red y correo (conexión sospechosa y phishing)

| ID | Tarea | Tamaño | Depende de |
| --- | --- | --- | --- |
| H4-01 | Ejecutor de TShark en contenedor sin red, con límites de CPU, memoria y tiempo, alimentado por cola de trabajos y volumen de solo lectura, sin acceso al socket de Docker | L | H1-03 |
| H4-02 | Extracción PCAP/PCAPNG: conversaciones, DNS, HTTP visible, metadatos TLS (SNI, versión, certificado observable), puertos; puntero al número de paquete | M | H4-01 |
| H4-03 | Heurísticas: beaconing por periodicidad, DNS anómalo, puertos inusuales, volumen de salida; tráfico cifrado reportado como no inspeccionado | M | H4-02 |
| H4-04 | `vigil analyze capture.pcap` | S | H4-02 |
| H4-05 | PCAP sintéticos de prueba versionados ya generados (sin importar Scapy) | S | — |
| H4-06 | Email Analyzer `.eml`: cabeceras, SPF/DKIM/DMARC declarados, discrepancias de remitente, URLs y hashes de adjuntos; nunca abre enlaces ni ejecuta adjuntos | M | H3-01 |
| H4-07 | Parsers de servidores web (Common/Combined), JSON/CSV de aplicaciones y JSON exportado de Wazuh | M | H2-01 |
| H4-08 | Playbooks `suspicious-network-connection` y `phishing` | M | H4-03, H4-06 |
| H4-09 | Escenarios de evaluación de ambos playbooks | M | H4-08 |

**Criterio de salida:** los cinco escenarios pasan los umbrales; un PCAP malformado o mayor de 500 MB falla de forma controlada sin tumbar la aplicación.

### H5 — Reporte final y lanzamiento v0.1.0

| ID | Tarea | Tamaño | Depende de |
| --- | --- | --- | --- |
| H5-01 | Renderizador PDF con ReportLab | M | H2-11, Q5 |
| H5-02 | Renderizador DOCX con `docxtpl`/python-docx; plantillas importadas renderizadas con `SandboxedEnvironment` de Jinja2 | M | H2-11, Q5 |
| H5-03 | Escapado de contenido y IOC desactivados (`hxxp`, `[.]`) en PDF y DOCX | S | H5-01, H5-02 |
| H5-04 | Validaciones que advierten: fuente por IOC, coherencia cronológica; marca de desfases entre fuentes en la línea de tiempo | S | H2-12 |
| H5-05 | `vigil review <caso>`: aprobar, corregir o pedir más investigación; queda en `human_action` | M | H1-10 |
| H5-06 | Versión final inmutable y firma Ed25519 del último hash al aprobar (clave fuera de la BD); `vigil verify` comprueba la firma | M | H5-05, H1-07 |
| H5-07 | Contexto de activos: importación CSV/YAML y matriz de severidad por criticidad | M | H2-09 |
| H5-08 | Registro de correcciones del analista (regla asociada y justificación), solo consultables; no cambian políticas | S | H5-05 |
| H5-09 | Pruebas adversariales: los ocho casos de §10.3 del PRD (logs incompletos, eventos contradictorios, IOC falsos, archivos malformados, fuentes caídas, inyección, timestamps inconsistentes, consultas sin resultados) | L | H4-09 |
| H5-10 | API FastAPI delgada en `localhost` con token, sobre la misma capa `app` | M | H2-13 |
| H5-11 | Medición de los requisitos no funcionales (500 MB PCAP, 1 M eventos, 5 min por herramienta, 3 investigaciones simultáneas) con datos de prueba | M | H4-01 |
| H5-12 | Documentación de usuario y de extensión (conectores y playbooks), revisión de licencias de terceros (TShark en la imagen, docxtpl, SigmaHQ, ATT&CK) | M | — |
| H5-13 | Respaldo conjunto de BD y artefactos | S | Q6 |

H5-10 no es necesaria para ningún criterio de §13 del PRD: si el calendario aprieta, es la primera candidata a posponer.

**Criterio de salida:** se cumplen todos los criterios de §13 del PRD (ver sección 6), las pruebas adversariales pasan los umbrales y el reporte de cada escenario se aprueba y firma.

## 6. Trazabilidad con los criterios de aceptación del PRD (§13)

| Criterio del PRD | Hito | Tareas |
| --- | --- | --- |
| Sesión interactiva por CLI | H1 | H1-14 |
| Interpretar solicitudes de investigación | H2 | H2-05, H2-13 |
| Ejecutar herramientas especializadas | H1–H2 | H1-08, H2-04 |
| Analizar archivos de logs | H2 | H2-02, H2-03, H2-04 |
| Analizar PCAP y PCAPNG | H4 | H4-01 – H4-03 |
| Extraer y enriquecer IOC | H3 | H3-01 – H3-05 |
| Relacionar hallazgos con ATT&CK | H3 | H3-08 |
| Registro de evidencias | H1 | H1-05, H1-06 |
| Identificar información insuficiente | H2 | H2-07, H3-09 |
| Conclusión justificada | H2 | H2-08, H2-09 |
| Reportes PDF | H5 | H5-01 |
| Reportes DOCX | H5 | H5-02 |
| Exportación JSON | H2 | H2-11 |
| Reportes con validación | H2, H5 | H2-12, H5-04 |
| Revisión antes de aprobar | H5 | H5-05 |
| Operaciones registradas | H1 | H1-06, H1-15 |
| Sin acciones destructivas autónomas | H1, H5 | H1-08, H5-09 |

## 7. Forma de trabajo

- **Ramas y revisión:** rama por tarea, PR con CI en verde y una revisión. Los cambios en el ledger, el validador, las políticas de permisos o los conectores externos requieren revisión explícita de seguridad.
- **Definición de terminado (cada tarea):** pruebas unitarias o de integración, sin secretos ni datos reales, documentación mínima de la interfaz pública y, si toca un playbook o prompt, evaluación ejecutada.
- **Versionado:** prompts, playbooks, parsers y esquema de reporte llevan versión; el caso guarda qué versiones usó.
- **Cadencia de evaluación:** flujo con LLM grabado en cada PR; evaluación con LLM real al cambiar prompt o modelo y antes de cerrar cada hito.
- **Cierre de hito:** demo del escenario, revisión de umbrales, revisión de riesgos y recalibración de tamaños.

## 8. Riesgos del plan

| Riesgo | Señal temprana | Respuesta |
| --- | --- | --- |
| El orquestador propio (D1) crece demasiado | H2-05 supera su tamaño o aparecen flujos ramificados | Reevaluar LangGraph al cierre de H2 |
| Las evaluaciones son inestables entre repeticiones | Variación de clasificación en el mismo escenario | Medir estabilidad como métrica; endurecer reglas deterministas antes de tocar prompts |
| Quince escenarios no bastan para medir precisión y recall | — | No fijar esos umbrales en el MVP; crecer el conjunto después |
| Cuotas de VirusTotal (4/min, 500/día) | Escenarios que fallan por cuota | Caché y OTX como fuente principal; VT opcional |
| El sandbox de TShark retrasa H4 | H4-01 sin cerrar a mitad del hito | Empezar H4-01 en paralelo a H3 |
| Licencias de la imagen Docker con TShark | Revisión pendiente al llegar a H5 | Revisar en H4, no en el lanzamiento |
| Sin separación real L1/L2 con un solo usuario | — | Declararlo como limitación del MVP; roles llegan con multiusuario |
| Exceso de alcance | Peticiones de reportes, integraciones o web antes de H5 | Al backlog posterior; solo entran por los criterios de §13 |

## 9. Backlog posterior al MVP

Por orden propuesto: Wazuh por API (habilita consultas tipo "eventos de DC01 en las últimas 24 h" sin cargar archivos), los otros siete tipos de reporte, casos similares con `pgvector`, GTIP mediante API, TheHive, interfaz web, multiusuario con roles L1/L2, objetivos de precisión y recall con un conjunto mayor.

La instalación, la configuración, el agente en lenguaje natural y la apariencia de la terminal se planifican aparte como H6 en [plan-experiencia.md](plan-experiencia.md).

## 10. Primeros pasos

1. Cerrar Q1 y Q2 y validar D1–D3 (sección 3).
2. Crear el repositorio con H1-01, H1-02 y H1-03.
3. Diseñar las tablas de H1-04 y el formato canónico del ledger (H1-06) antes de cualquier herramienta.
4. Preparar en paralelo los datos sintéticos de fuerza bruta (H2-15), que no dependen de código.
5. Al cerrar H1, medir la velocidad real y convertir los tamaños S/M/L en un calendario.
