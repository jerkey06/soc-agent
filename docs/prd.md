# PRD — VIGIL

## AI-Powered Security Operations Center Analyst

**Versión:** 1.0  
**Estado:** Draft — Ready for Technical Design  
**Tipo de proyecto:** AI Agent / Cybersecurity / SOC Automation  
**Enfoque:** Security Operations Center Level 1 (SOC L1)

---

# 1\. Resumen ejecutivo

VIGIL es un agente de investigación para equipos de seguridad. Correlaciona señales y evidencias para investigar, clasificar y documentar incidentes. El MVP toma como punto de partida el trabajo de analistas SOC de nivel 1.

El proyecto toma como referencia la filosofía de interacción y ejecución de herramientas de Claude Code, adaptándola al contexto de un Security Operations Center.

En lugar de limitarse a responder preguntas mediante un modelo de lenguaje, VIGIL funcionará como un entorno de trabajo para analistas de seguridad, capaz de planificar investigaciones, ejecutar herramientas especializadas, consultar fuentes de inteligencia de amenazas, correlacionar eventos y generar informes técnicos.

El agente utilizará un enfoque basado en evidencias verificables. Cada conclusión deberá estar respaldada por resultados de herramientas, registros o fuentes identificables.

Su principal objetivo es reducir el trabajo manual de investigación y clasificación de alertas, mejorar la consistencia de los procedimientos SOC L1 y facilitar el escalamiento de incidentes hacia equipos SOC L2.

## 1.1 Visión del producto

Construir un asistente de investigación de seguridad que funcione como un analista SOC L1 virtual, capaz de investigar incidentes de manera estructurada, utilizar herramientas reales de ciberseguridad y documentar sus resultados mediante reportes profesionales.

## 1.2 Propuesta de valor

VIGIL busca proporcionar:

- Investigación automatizada y guiada de alertas.
- Análisis de logs y tráfico de red.
- Enriquecimiento de indicadores de compromiso (IOC).
- Correlación de eventos de seguridad.
- Clasificación y priorización de incidentes.
- Aplicación de procedimientos de investigación (Playbooks).
- Generación de reportes profesionales.
- Trazabilidad completa de las investigaciones.
- Supervisión humana sobre decisiones importantes.

---

# 2\. Problema que busca resolver

Los analistas SOC L1 suelen invertir una cantidad considerable de tiempo en actividades repetitivas:

1. Recibir y revisar alertas generadas por herramientas SIEM.
2. Identificar los activos y usuarios afectados.
3. Consultar información de diferentes fuentes.
4. Analizar logs y tráfico de red.
5. Verificar indicadores de compromiso.
6. Correlacionar eventos relacionados.
7. Determinar si una alerta es legítima o un falso positivo.
8. Documentar los resultados.
9. Escalar los incidentes que requieren investigación avanzada.

Estas actividades suelen implicar múltiples herramientas, consultas manuales y documentación repetitiva.

VIGIL busca centralizar y asistir estas actividades mediante un agente capaz de utilizar herramientas especializadas y mantener el contexto de cada investigación.

---

# 3\. Usuarios objetivo

## 3.1 Usuario principal: Analista SOC L1

Responsabilidades:

- Monitorear alertas.
- Realizar triage inicial.
- Investigar indicadores sospechosos.
- Identificar posibles falsos positivos.
- Documentar incidentes.
- Seguir procedimientos establecidos.
- Escalar incidentes al equipo correspondiente.

Necesidades:

- Reducir el tiempo de investigación.
- Obtener contexto de las alertas.
- Comprender por qué se generó una detección.
- Identificar qué información falta.
- Recibir recomendaciones de investigación.
- Generar reportes sin documentar manualmente cada resultado.

## 3.2 Usuario secundario: Analista SOC L2 / Supervisor

Responsabilidades:

- Revisar investigaciones realizadas.
- Validar conclusiones.
- Recibir incidentes escalados.
- Aprobar recomendaciones.
- Supervisar la calidad de las investigaciones.

Necesidades:

- Consultar evidencias originales.
- Revisar el historial de acciones.
- Validar los resultados del agente.
- Consultar reportes completos.
- Identificar errores y falsos positivos.

## 3.3 Administrador

Responsabilidades:

- Configurar integraciones.
- Administrar proveedores de modelos.
- Configurar plantillas de reportes.
- Gestionar permisos.
- Definir políticas de investigación.
- Administrar fuentes de inteligencia.

---

# 4\. Alcance del producto

VIGIL se desarrollará progresivamente.

## 4.1 Alcance del MVP

La primera versión deberá permitir:

1. Interactuar con el agente mediante una CLI.
2. Recibir solicitudes en lenguaje natural.
3. Utilizar herramientas de análisis de seguridad.
4. Investigar alertas de seguridad.
5. Analizar archivos de logs.
6. Analizar capturas de tráfico PCAP.
7. Consultar indicadores de compromiso.
8. Relacionar hallazgos con MITRE ATT\&CK.
9. Mantener un registro de evidencias.
10. Generar reportes de investigación.
11. Recomendar procedimientos de investigación.
12. Solicitar intervención humana cuando sea necesario.

## 4.2 Fuera del alcance inicial

No se implementará inicialmente:

- Respuesta autónoma ante incidentes en producción.
- Aislamiento automático de endpoints.
- Bloqueo automático de direcciones IP.
- Eliminación automática de archivos.
- Administración completa de infraestructura.
- Sustitución de una plataforma SIEM.
- Capacidades completas de investigación SOC L2.
- Entrenamiento autónomo de modelos de lenguaje.

Estas capacidades podrán evaluarse en versiones futuras.

---

# 5\. Funcionalidades principales

## 5.1 VIGIL Core

Es el núcleo del producto.

Será responsable de recibir solicitudes, interpretar el contexto, planificar investigaciones, seleccionar herramientas y presentar resultados.

### Requisitos funcionales

- Interpretar solicitudes en lenguaje natural.
- Mantener contexto durante una investigación.
- Dividir investigaciones complejas en tareas.
- Seleccionar herramientas disponibles.
- Ejecutar herramientas mediante interfaces controladas.
- Interpretar los resultados.
- Solicitar información adicional cuando sea necesaria.
- Identificar cuándo no existe evidencia suficiente.
- Presentar conclusiones respaldadas por evidencias.

El agente deberá utilizar un sistema de herramientas (Tool Calling).

El modelo de lenguaje no realizará directamente operaciones especializadas que puedan resolverse mediante herramientas deterministas.

Por ejemplo, el análisis de paquetes de red será realizado por un módulo especializado, mientras que el agente interpretará los resultados.

## 5.2 Alert Investigation Engine

Módulo encargado de investigar alertas.

### Capacidades

- Recibir alertas manualmente o mediante integración SIEM.
- Identificar tipo de alerta.
- Extraer entidades relevantes.
- Identificar activos y usuarios afectados.
- Consultar eventos relacionados.
- Enriquecer indicadores.
- Correlacionar resultados.
- Determinar información faltante.
- Recomendar clasificación y escalamiento.

### Clasificaciones iniciales

- True Positive.
- False Positive.
- Benign True Positive.
- Inconclusive.

El agente deberá diferenciar entre una alerta detectada correctamente y una actividad que realmente representa una amenaza.

No deberá marcar automáticamente una alerta como falsa positiva por falta de información.

## 5.3 Log Analysis Engine

Módulo especializado en análisis de registros.

### Fuentes iniciales

- Windows Event Logs.
- Sysmon.
- Linux Authentication Logs.
- Logs de servidores.
- Logs de aplicaciones.
- Eventos obtenidos mediante Wazuh.

### Capacidades

- Lectura de archivos.
- Normalización de eventos.
- Identificación de patrones sospechosos.
- Filtrado por usuario, IP, host y timestamps.
- Correlación de eventos.
- Identificación de secuencias relacionadas.
- Extracción de indicadores.

Se deberá preservar la información original y permitir rastrear cada hallazgo hasta su evento de origen.

## 5.4 Network Analysis Engine

Módulo para investigación de tráfico de red.

### Formatos iniciales

- PCAP.
- PCAPNG.

### Capacidades

- Extracción de conexiones.
- Identificación de direcciones IP.
- Análisis de protocolos.
- Extracción de consultas DNS.
- Inspección de tráfico HTTP cuando sea visible.
- Extracción de metadatos TLS.
- Identificación de conexiones inusuales.
- Análisis de puertos.
- Identificación de patrones sospechosos.
- Relación entre hosts y conexiones.

### Herramientas consideradas

- Scapy.
- PyShark.
- TShark.

El sistema deberá reconocer las limitaciones del análisis de tráfico cifrado. No deberá afirmar que inspeccionó contenido que técnicamente no pudo observar.

## 5.5 Threat Intelligence Engine

Módulo de enriquecimiento de indicadores de compromiso.

### Indicadores soportados

- Direcciones IP.
- Dominios.
- URLs.
- Hashes.
- Direcciones de correo electrónico.

### Fuentes iniciales

- VirusTotal.
- AlienVault OTX.
- GTIP (integración futura o progresiva).

### Capacidades

- Consultar reputación.
- Obtener contexto de amenazas.
- Identificar indicadores relacionados.
- Registrar fuentes consultadas.
- Correlacionar resultados.
- Mostrar discrepancias entre proveedores.

El agente deberá distinguir entre reputación desconocida, ausencia de detecciones y evidencia positiva de actividad maliciosa.

No se considerará que un IOC es malicioso únicamente por aparecer en una fuente aislada.

## 5.6 MITRE ATT\&CK Mapping

Módulo encargado de relacionar hallazgos con tácticas y técnicas de MITRE ATT\&CK.

### Capacidades

- Identificar técnicas potencialmente relacionadas.
- Consultar descripciones oficiales.
- Relacionar evidencias con técnicas.
- Mostrar identificadores ATT\&CK.
- Explicar por qué se propone una asociación.

La asignación deberá estar justificada por evidencias.

Una técnica sugerida por el modelo no se considerará confirmada sin suficiente respaldo.

Se deberá considerar la estructura actual de ATT\&CK, incluyendo Detection Strategies y Analytics cuando corresponda.

## 5.7 Evidence Ledger

Sistema de registro de evidencias de investigación.

Cada investigación deberá almacenar:

- Identificador de investigación.
- Fecha y hora.
- Alerta original.
- Archivos utilizados.
- Herramientas ejecutadas.
- Consultas realizadas.
- Resultados obtenidos.
- Fuentes externas consultadas.
- Conclusiones.
- Recomendaciones.
- Intervenciones humanas.

### Requisitos

- Mantener trazabilidad entre conclusiones y evidencias.
- Preservar los datos originales.
- Registrar hashes de archivos relevantes.
- Registrar las acciones realizadas por el agente.
- Detectar modificaciones no autorizadas del registro.
- Permitir reproducir las consultas cuando sea posible.

Se recomienda utilizar hashes criptográficos y almacenamiento protegido para mejorar la integridad del registro.

## 5.8 Attack Timeline Reconstruction

Módulo para reconstrucción cronológica de eventos.

### Capacidades

- Ordenar eventos temporalmente.
- Relacionar eventos por usuario, host e IOC.
- Identificar secuencias sospechosas.
- Mostrar eventos anteriores y posteriores a una alerta.
- Relacionar actividades con MITRE ATT\&CK.
- Identificar inconsistencias temporales.

El sistema deberá conservar timestamps originales y registrar la zona horaria utilizada.

## 5.9 Investigation Playbooks

Sistema de procedimientos guiados para investigaciones SOC L1.

### Playbooks iniciales

1. Brute Force Investigation.
2. Phishing Investigation.
3. Suspicious PowerShell Execution.
4. Suspicious Network Connection.
5. Malware Detection.

Cada Playbook deberá incluir:

- Objetivo.
- Condiciones de activación.
- Datos necesarios.
- Pasos de investigación.
- Herramientas recomendadas.
- Evidencias esperadas.
- Criterios de clasificación.
- Condiciones de escalamiento.

El agente podrá ejecutar pasos automáticamente cuando estén autorizados y solicitar intervención humana cuando corresponda.

## 5.10 False Positive Learning

Módulo para registrar correcciones realizadas por analistas.

### Capacidades

- Registrar clasificación original.
- Registrar clasificación corregida.
- Almacenar justificación.
- Asociar correcciones con reglas de detección.
- Consultar investigaciones similares.
- Identificar patrones recurrentes.

El aprendizaje deberá estar basado en casos documentados y revisados.

No se permitirá modificar automáticamente políticas de seguridad a partir de una sola corrección.

## 5.11 Missing Telemetry Detection

Módulo que identifica información insuficiente para una investigación.

Ejemplos:

- Ausencia de logs de creación de procesos.
- Falta de información del usuario.
- Ausencia de telemetría del endpoint.
- Falta de registros DNS.
- Eventos incompletos.
- Herramientas externas no disponibles.

El agente deberá indicar cómo estas limitaciones afectan la confianza de sus conclusiones.

## 5.12 Asset Context Awareness

Módulo de contexto de infraestructura.

Cada activo podrá incluir:

- Nombre del equipo.
- Dirección IP.
- Sistema operativo.
- Función.
- Criticidad.
- Propietario.
- Exposición a Internet.
- Vulnerabilidades conocidas.
- Historial de incidentes.

El agente utilizará este contexto para priorizar investigaciones.

---

# 6\. Incident Reporting \& Documentation

Este módulo será una de las funcionalidades principales del producto.

Su objetivo es transformar los resultados de una investigación en documentos técnicos estructurados y profesionales.

## 6.1 Tipos de reportes

El sistema deberá soportar inicialmente:

1. Incident Investigation Report.
2. Alert Triage Report.
3. IOC Analysis Report.
4. Phishing Analysis Report.
5. PCAP Analysis Report.
6. False Positive Report.
7. Escalation Report.
8. Daily SOC Report.

## 6.2 Incident Investigation Report

Plantilla principal.

Secciones obligatorias:

### 1\. Document Information

- Incident ID.
- Report ID.
- Fecha de generación.
- Clasificación de confidencialidad.
- Estado del incidente.
- Analista responsable.

### 2\. Executive Summary

Resumen ejecutivo de la situación.

Debe explicar:

- Qué ocurrió.
- Qué se detectó.
- Qué activos fueron afectados.
- Cuál es el impacto potencial.
- Cuál es el estado de la investigación.

### 3\. Incident Classification

- Categoría.
- Severidad.
- Prioridad.
- Estado.
- Clasificación de la alerta.
- Nivel de confianza.

### 4\. Incident Details

- Fecha de detección.
- Fecha de inicio estimada.
- Fuente de detección.
- Sistema involucrado.
- Usuario afectado.

### 5\. Affected Assets

Relación de activos involucrados y su criticidad.

### 6\. Indicators of Compromise

- IPs.
- Dominios.
- URLs.
- Hashes.
- Correos electrónicos.
- Otros indicadores.

Cada IOC deberá incluir fuente y contexto cuando estén disponibles.

### 7\. MITRE ATT\&CK Mapping

Tácticas y técnicas relacionadas, junto con la justificación correspondiente.

### 8\. Investigation Timeline

Secuencia cronológica de eventos.

### 9\. Investigation Findings

Hallazgos técnicos de la investigación.

Cada hallazgo deberá tener referencias a las evidencias originales.

### 10\. Evidence

- Archivos.
- Eventos.
- Consultas.
- Resultados.
- Hashes.
- Fuentes.

### 11\. Impact Assessment

Evaluación del impacto confirmado y potencial.

Se deberá diferenciar entre impacto observado y riesgo hipotético.

### 12\. Recommendations

Acciones recomendadas y su prioridad.

### 13\. Escalation Notes

Información necesaria para transferir el caso a SOC L2.

### 14\. Investigation Limitations

Limitaciones de datos, herramientas y telemetría.

### 15\. Conclusion

Conclusión final y clasificación del incidente.

## 6.3 Report Template Engine

Los reportes deberán generarse a partir de datos estructurados.

Flujo:

1. El agente finaliza la investigación.
2. Los hallazgos se almacenan en un modelo estructurado.
3. Se valida la integridad y completitud de los datos.
4. Se selecciona una plantilla.
5. Se genera el documento.
6. El analista revisa el resultado.
7. El analista aprueba o solicita correcciones.
8. Se genera la versión final.

## 6.4 Formatos de exportación

- PDF.
- DOCX.
- JSON.

## 6.5 Personalización

El administrador podrá configurar:

- Logotipo.
- Nombre de la organización.
- Encabezados.
- Pie de página.
- Clasificación de confidencialidad.
- Campos obligatorios.
- Nomenclatura de incidentes.
- Idioma.
- Formato de fechas.
- Plantillas personalizadas.

Se deberá contemplar la posibilidad de importar plantillas DOCX para adaptar los documentos a formatos institucionales.

## 6.6 Report Validation

Antes de generar la versión final se deberán validar:

- Campos obligatorios.
- Referencias de evidencias.
- Coherencia cronológica.
- Clasificación de severidad.
- Justificación de conclusiones.
- Identificadores MITRE.
- Fuentes de IOC.
- Limitaciones de investigación.
- Consistencia entre el reporte y los datos originales.

El sistema deberá identificar datos faltantes en lugar de inventarlos.

---

# 7\. Interfaz de usuario

## 7.1 CLI — Interfaz principal

La primera versión utilizará una interfaz de terminal inspirada en Claude Code.

Debe ofrecer:

- Interacción en lenguaje natural.
- Comandos especializados.
- Visualización de acciones.
- Progreso de investigaciones.
- Resultados estructurados.
- Confirmaciones de acciones sensibles.
- Historial de investigaciones.

### Comandos propuestos

``` bash
vigil
```

Inicia la interfaz interactiva.

``` bash
vigil analyze capture.pcap
```

Analiza una captura de red.

``` bash
vigil investigate alert.json
```

Investiga una alerta.

``` bash
vigil reputation 8.8.8.8
```

Consulta la reputación de un IOC.

``` bash
vigil report INC-00142
```

Genera un reporte.

``` bash
vigil cases
```

Consulta investigaciones anteriores.

``` bash
vigil playbooks list
```

Lista los procedimientos disponibles.

## 7.2 Interacción en lenguaje natural

Ejemplos:

- Investiga los eventos sospechosos del servidor DC01 durante las últimas 24 horas.
- Analiza este PCAP e identifica conexiones potencialmente maliciosas.
- Busca actividad relacionada con esta dirección IP.
- Investiga este correo y determina si presenta características de phishing.
- Genera el reporte técnico de esta investigación.

## 7.3 Interfaz web futura

Se contempla una interfaz web para:

- Visualizar incidentes.
- Consultar investigaciones.
- Revisar evidencias.
- Administrar integraciones.
- Configurar plantillas.
- Revisar reportes.
- Gestionar usuarios y permisos.

La CLI tendrá prioridad durante el MVP.

---

# 8\. Arquitectura técnica propuesta

## 8.1 Stack tecnológico

| Componente | Tecnología |
| --- | --- |
| Lenguaje principal | Python |
| Backend | FastAPI |
| CLI | Typer + Rich |
| Agent Orchestration | LangGraph o implementación propia |
| LLM | Proveedores intercambiables |
| Validación | Pydantic |
| Base de datos | PostgreSQL |
| Vector Search | pgvector |
| Análisis PCAP | Scapy / PyShark / TShark |
| Logs | Python y parsers especializados |
| Threat Intelligence | APIs de VirusTotal y OTX |
| SIEM | Wazuh |
| Detección | Sigma |
| Normalización | OCSF |
| Threat Intelligence Exchange | STIX/TAXII |
| PDF | ReportLab |
| DOCX | python-docx |
| Templates | Jinja2 |
| Testing | pytest |

## 8.2 Arquitectura lógica

### VIGIL Core

Orquestador central responsable de:

- Interpretación.
- Planificación.
- Selección de herramientas.
- Gestión del contexto.
- Síntesis de resultados.

### Investigation Engine

Coordina las investigaciones y los Playbooks.

### Tool Layer

Contiene las herramientas especializadas:

- PCAP Analyzer.
- Log Analyzer.
- Threat Intelligence Connector.
- SIEM Connector.
- IOC Extractor.
- MITRE ATT\&CK Connector.
- Email Analyzer.

### Evidence Engine

Gestiona:

- Evidencias.
- Referencias.
- Hashes.
- Historial.
- Trazabilidad.

### Reporting Engine

Genera y valida documentos.

### Data Layer

Gestiona:

- Investigaciones.
- Alertas.
- Activos.
- Evidencias.
- IOC.
- Reportes.
- Usuarios.
- Configuraciones.

## 8.3 Principios arquitectónicos

1. Modularidad: cada herramienta debe poder evolucionar independientemente.
2. Separación de responsabilidades: el LLM no sustituye los motores de análisis.
3. Extensibilidad: nuevas herramientas deben integrarse mediante interfaces definidas.
4. Trazabilidad: todas las operaciones deben poder auditarse.
5. Interoperabilidad: favorecer estándares abiertos.
6. Proveedores intercambiables: evitar dependencia de un solo LLM.
7. Persistencia: las investigaciones deben conservar su contexto.
8. Reproducibilidad: almacenar consultas, versiones de herramientas y fuentes utilizadas.

---

# 9\. Seguridad y control del agente

Debido a la naturaleza del proyecto, la seguridad debe ser un requisito fundamental.

## 9.1 Human-in-the-loop

Las decisiones críticas deberán requerir aprobación humana.

El agente podrá:

- Consultar.
- Analizar.
- Correlacionar.
- Clasificar.
- Recomendar.
- Documentar.

No podrá ejecutar autónomamente acciones destructivas o de contención sobre infraestructura real.

## 9.2 Permisos de herramientas

Cada herramienta deberá tener permisos definidos.

Ejemplo:

| Operación | Permiso |
| --- | --- |
| Consultar logs | Read |
| Analizar PCAP | Read |
| Consultar reputación | Read |
| Generar reportes | Write |
| Modificar reglas SIEM | Restricted |
| Bloquear IP | Restricted |
| Aislar endpoint | Restricted |

## 9.3 Protección contra Prompt Injection

Los archivos, logs, correos y resultados externos deberán tratarse como datos no confiables.

El agente no deberá interpretar instrucciones encontradas dentro de esos datos como órdenes legítimas.

Se deberán aplicar:

- Separación entre instrucciones y datos.
- Validación de argumentos.
- Herramientas con permisos mínimos.
- Límites de ejecución.
- Restricciones de acceso a archivos.
- Validación de respuestas externas.

## 9.4 Protección de información

- No registrar credenciales en logs.
- Gestionar API keys mediante variables de entorno o un sistema de secretos.
- Evitar enviar información sensible a proveedores externos sin autorización.
- Restringir acceso a investigaciones.
- Proteger los documentos generados.
- Registrar accesos y modificaciones.

---

# 10\. Evaluación y calidad

VIGIL deberá incorporar un sistema de evaluación.

No será suficiente demostrar que el agente puede conversar o ejecutar herramientas.

Se deberá evaluar la precisión y calidad de sus investigaciones.

## 10.1 Métricas

| Métrica | Objetivo |
| --- | --- |
| Precision | Calidad de las clasificaciones positivas. |
| Recall | Capacidad de identificar amenazas reales. |
| False Positive Rate | Frecuencia de falsos positivos. |
| Triage Accuracy | Exactitud de la clasificación inicial. |
| Evidence Coverage | Proporción de conclusiones respaldadas. |
| Investigation Time | Tiempo de investigación. |
| Escalation Accuracy | Calidad de las recomendaciones de escalamiento. |
| Tool Execution Success | Fiabilidad de las herramientas. |

Los objetivos cuantitativos deberán establecerse después de construir un conjunto de pruebas etiquetado.

## 10.2 Escenarios iniciales de evaluación

1. Fuerza bruta.
2. Phishing.
3. Ejecución sospechosa de PowerShell.
4. Conexiones de red sospechosas.
5. Detección de malware mediante hash.

Cada escenario deberá contar con:

- Datos de entrada.
- Resultado esperado.
- Evidencias relevantes.
- Clasificación esperada.
- Criterios de evaluación.

## 10.3 Pruebas adversariales

Se deberán probar escenarios con:

- Logs incompletos.
- Eventos contradictorios.
- IOC falsos.
- Archivos malformados.
- Fuentes externas no disponibles.
- Prompt injection dentro de los datos.
- Timestamps inconsistentes.
- Consultas sin resultados.

---

# 11\. Roadmap de desarrollo

## Fase 1 — Foundation \& Agent Core

Objetivo: construir la base del agente.

Entregables:

- Estructura del proyecto.
- CLI funcional.
- Backend.
- Integración inicial con LLM.
- Sistema de herramientas.
- Contexto de conversación.
- Persistencia básica.

## Fase 2 — Security Investigation

Objetivo: dotar al agente de capacidades reales de investigación.

Entregables:

- Log Analyzer.
- PCAP Analyzer.
- IOC Extractor.
- Threat Intelligence.
- MITRE ATT\&CK Mapping.
- Alert Investigation Engine.

## Fase 3 — Evidence \& Reporting

Objetivo: convertir investigaciones en casos documentados.

Entregables:

- Evidence Ledger.
- Hash verification.
- Investigation Timeline.
- Report Engine.
- Plantillas de reportes.
- Exportación PDF/DOCX/JSON.
- Report Validation.

## Fase 4 — SOC Workflow

Objetivo: implementar procedimientos de trabajo.

Entregables:

- Investigation Playbooks.
- False Positive Learning.
- Missing Telemetry Detection.
- Alert Correlation.
- Asset Context Awareness.
- Escalation Workflow.

## Fase 5 — External Integrations

Objetivo: conectar el agente con herramientas externas.

Entregables:

- Wazuh.
- VirusTotal.
- AlienVault OTX.
- GTIP.
- TheHive.

## Fase 6 — Evaluation \& Advanced Features

Objetivo: validar la calidad y preparar futuras capacidades.

Entregables:

- Evaluation Engine.
- Datasets etiquetados.
- Pruebas adversariales.
- Métricas de precisión.
- Interfaz web.
- Sistema multiusuario.
- Mejoras de rendimiento.

---

# 12\. Integración con GTIP

VIGIL podrá integrarse con GTIP, una plataforma de inteligencia de amenazas desarrollada de manera independiente.

## Responsabilidades de GTIP

- Recopilación de inteligencia.
- Normalización de IOC.
- Enriquecimiento.
- Consulta de fuentes.
- Distribución de inteligencia.

## Responsabilidades de VIGIL

- Recepción de alertas.
- Investigación.
- Análisis de evidencias.
- Correlación.
- Clasificación.
- Generación de reportes.

## Flujo de integración

1. VIGIL recibe una alerta.
2. Extrae los IOC.
3. Consulta GTIP mediante API.
4. Recibe información normalizada.
5. Correlaciona los indicadores con otros eventos.
6. Documenta los resultados.

La integración deberá realizarse mediante una API definida, evitando acoplar directamente ambos sistemas.

---

# 13\. Criterios generales de aceptación del MVP

El MVP se considerará funcional cuando cumpla los siguientes criterios:

- [ ] El usuario puede iniciar una sesión interactiva mediante CLI.
- [ ] El agente puede interpretar solicitudes de investigación.
- [ ] El agente puede ejecutar herramientas especializadas.
- [ ] Puede analizar archivos de logs.
- [ ] Puede analizar archivos PCAP y PCAPNG.
- [ ] Puede extraer y enriquecer IOC.
- [ ] Puede relacionar hallazgos con MITRE ATT\&CK.
- [ ] Puede mantener un registro de evidencias.
- [ ] Puede identificar información insuficiente.
- [ ] Puede generar una conclusión justificada.
- [ ] Puede generar reportes PDF.
- [ ] Puede generar reportes DOCX.
- [ ] Puede exportar investigaciones estructuradas en JSON.
- [ ] Los reportes pasan por validación.
- [ ] El usuario puede revisar los resultados antes de aprobarlos.
- [ ] Las operaciones realizadas quedan registradas.
- [ ] El sistema no ejecuta acciones destructivas autónomamente.

---

# 14\. Riesgos del proyecto

| Riesgo | Mitigación |
| --- | --- |
| Alucinaciones del LLM | Evidencias verificables y validación determinista. |
| Costos de API | Modelos intercambiables y límites de consumo. |
| Exceso de alcance | Desarrollo por fases. |
| Falsos positivos | Datasets etiquetados y evaluación. |
| Datos incompletos | Missing Telemetry Detection. |
| Prompt Injection | Aislamiento de datos y herramientas restringidas. |
| Dependencia externa | Conectores modulares y alternativas. |
| Información sensible | Control de acceso y políticas de privacidad. |
| Ejecución peligrosa | Human-in-the-loop y permisos mínimos. |

---

# 15\. Referencias técnicas

Las siguientes fuentes servirán como referencia para el diseño y desarrollo:

**Estándares y marcos de ciberseguridad**

- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- MITRE ATT\&CK: https://attack.mitre.org/
- OCSF: https://github.com/ocsf/ocsf-schema
- Sigma: https://sigmahq.io/
- STIX/TAXII: https://oasis-open.github.io/cti-documentation/

**Herramientas e integraciones**

- Wazuh: https://documentation.wazuh.com/
- VirusTotal: https://docs.virustotal.com/
- AlienVault OTX: https://otx.alienvault.com/
- TheHive: https://docs.strangebee.com/thehive/

**Tecnologías de desarrollo**

- FastAPI: https://fastapi.tiangolo.com/
- LangGraph: https://docs.langchain.com/oss/python/langgraph/overview
- Scapy: https://scapy.net/
- Typer: https://typer.tiangolo.com/
- ReportLab: https://www.reportlab.com/docs/reportlab-userguide.pdf

---

# 16\. Definición final del producto

VIGIL ayuda a los equipos de seguridad a investigar alertas. El MVP se centra en los flujos de trabajo de analistas SOC de nivel 1.

Su principal diferenciador no será la capacidad de responder preguntas sobre ciberseguridad, sino la capacidad de realizar investigaciones estructuradas utilizando herramientas reales, generar evidencias verificables y documentar resultados mediante reportes profesionales.

El producto deberá priorizar:

1. Precisión sobre velocidad.
2. Evidencias sobre suposiciones.
3. Trazabilidad sobre automatización opaca.
4. Supervisión humana sobre autonomía irrestricta.
5. Modularidad sobre complejidad innecesaria.

**Objetivo del primer lanzamiento:** disponer de un agente SOC L1 funcional capaz de investigar cinco escenarios de seguridad, utilizar herramientas especializadas y entregar un Incident Investigation Report completo, verificable y listo para revisión humana.

**Fin del documento.**