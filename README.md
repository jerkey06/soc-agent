<div align="center">

# VIGIL

**AUTONOMOUS SECURITY INVESTIGATION AGENT**

*Every alert has a story. VIGIL finds it.*

VIGIL vigila señales, investiga alertas y correlaciona evidencias para ayudarte a entender
qué sucede dentro de tu infraestructura.

[![CI](https://github.com/jerkey06/vigil/actions/workflows/ci.yml/badge.svg)](https://github.com/jerkey06/vigil/actions/workflows/ci.yml)
[![Licencia: Apache-2.0](https://img.shields.io/badge/licencia-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![PostgreSQL 18](https://img.shields.io/badge/PostgreSQL-18-4169E1.svg?logo=postgresql&logoColor=white)](compose.yaml)
[![Estado: v0.1.0.dev0](https://img.shields.io/badge/estado-pre--release-orange.svg)](vigil_investigate/__init__.py)
[![Ruff](https://img.shields.io/badge/lint-ruff-261230.svg)](https://github.com/astral-sh/ruff)

[Guía de usuario](docs/guia-usuario.md) ·
[Extender](docs/extension.md) ·
[Diseño técnico](docs/diseno-tecnico.md) ·
[PRD](docs/prd.md) ·
[Contribuir](CONTRIBUTING.md) ·
[Seguridad](SECURITY.md)

</div>

---

> **English summary.** VIGIL is an open-source security investigation agent. It investigates
> alerts and correlates evidence from logs, packet captures and email using versioned playbooks. Every
> original file and tool result goes into a tamper-evident, hash-chained *Evidence Ledger*. Every
> claim in the report must cite that evidence. A human analyst closes or escalates the case, and
> the final report is signed with Ed25519. The agent never takes response actions: it does not
> block, delete or isolate anything. It sends no data out unless you configure it to. The docs
> are in Spanish; the reports come in Spanish and English.

## Índice

- [Por qué VIGIL](#por-qué-vigil)
- [Características](#características)
- [Cómo funciona](#cómo-funciona)
- [En acción](#en-acción)
- [Inicio rápido](#inicio-rápido)
- [Uso](#uso)
- [Playbooks incluidos](#playbooks-incluidos)
- [Fuentes de datos admitidas](#fuentes-de-datos-admitidas)
- [Seguridad y privacidad](#seguridad-y-privacidad)
- [Calidad y evaluación](#calidad-y-evaluación)
- [Arquitectura](#arquitectura)
- [Configuración](#configuración)
- [Hoja de ruta](#hoja-de-ruta)
- [Contribuir](#contribuir)
- [Licencia y avisos](#licencia-y-avisos)

## Por qué VIGIL

Los equipos de seguridad repiten los mismos pasos para muchas alertas:

- abrir los logs;
- filtrar por host y ventana de tiempo;
- buscar la reputación de una IP;
- copiar evidencias a un informe.

Los asistentes basados solo en un LLM aceleran eso, pero sus conclusiones son difíciles de
auditar.

VIGIL invierte el enfoque:

- **El procedimiento es determinista.** Cada categoría de alerta ejecuta un playbook YAML con
  versión, revisable en un PR.
- **La evidencia manda.** Una afirmación sin evidencia válida en el ledger no llega al informe.
- **Una carencia nunca es un «no pasó nada».** Si falta telemetría, el caso queda
  `ESPERANDO_ANALISTA` y el informe dice qué falta.
- **El humano decide.** El agente recomienda y el analista aprueba, corrige o escala. Cada
  corrección queda registrada con su justificación.

## Características

| | |
| --- | --- |
| 🔎 **Investigación guiada** | Cinco playbooks (fuerza bruta, PowerShell sospechoso, hash de malware, conexión de red sospechosa y phishing), con condiciones de escalamiento explícitas |
| 🧾 **Evidence Ledger** | Cadena de hashes SHA-256 de solo inserción, con originales direccionados por contenido. `vigil verify` detecta cualquier alteración |
| ✍️ **Informes firmados** | 15 secciones en español o inglés, exportables a JSON, PDF y DOCX (con plantilla institucional). IOC desactivados (`hxxp`, `[.]`) y firma Ed25519 al aprobar |
| 🧠 **LLM opcional y acotado** | OpenRouter o un modelo local (Ollama u otro servidor compatible con OpenAI). El modelo solo propone; la aplicación valida cada afirmación y cada herramienta |
| 🕵️ **Privacidad por diseño** | Tres políticas de datos: `local`, `remote_pseudonymized` y `remote`. Con la seudonimizada, usuarios, equipos, IP y dominios internos se envían con seudónimos |
| 🌐 **Inteligencia de amenazas** | AlienVault OTX y VirusTotal, con caché, cuotas y agregación prudente. Una sola fuente no basta para corroborar |
| 🎯 **MITRE ATT&CK y Sigma** | Catálogo ATT&CK versionado y reglas de SigmaHQ evaluadas con un motor propio, con atribución al autor |
| 📦 **Capturas aisladas** | TShark en un contenedor sin red, sin privilegios y de solo lectura, con límites de CPU y memoria |
| 🏢 **Contexto del activo** | El inventario (CSV o YAML) aporta la criticidad, que eleva la severidad y el escalamiento |
| 🔌 **CLI y API local** | CLI con Typer y Rich, y API FastAPI en loopback con token Bearer |
| 💾 **Respaldo verificable** | Respaldo y restauración de la base y los originales, con manifiesto SHA-256 |

## Cómo funciona

```mermaid
flowchart LR
    A[Alerta JSON] --> P{Playbook<br/>según categoría}
    L[Logs, PCAP, .eml] --> I[Ingesta y<br/>normalización OCSF]
    I --> S[(Almacén de originales<br/>SHA-256)]
    I --> E[(Eventos)]
    P --> T[Herramientas locales<br/>logs.query · sigma · pcap<br/>email · intel]
    E --> T
    T --> LG[(Evidence Ledger<br/>cadena de hashes)]
    LG --> EV[Evaluación<br/>clasificación · confianza<br/>severidad · escalamiento]
    EV --> R{Revisión<br/>del analista}
    R -->|aprobar / escalar| F[Informe final<br/>firmado Ed25519]
    R -->|corregir| EV
    R -->|más investigación| P
```

Cada caso sigue una máquina de estados explícita, y una transición no permitida se rechaza:

```mermaid
stateDiagram-v2
    [*] --> RECIBIDA
    RECIBIDA --> PLANIFICADA
    PLANIFICADA --> RECOLECTANDO
    PLANIFICADA --> ESPERANDO_ANALISTA
    RECOLECTANDO --> ANALIZADA
    RECOLECTANDO --> ESPERANDO_ANALISTA
    ESPERANDO_ANALISTA --> RECOLECTANDO
    ESPERANDO_ANALISTA --> ANALIZADA
    ANALIZADA --> EN_REVISION
    EN_REVISION --> CERRADA
    EN_REVISION --> ESCALADA
    EN_REVISION --> RECOLECTANDO
    CERRADA --> [*]
    ESCALADA --> [*]
```

## En acción

Capturas reales de un caso de fuerza bruta SSH con el escenario sintético
[`evals/brute-force-malicious`](evals/brute-force-malicious/) y el activo `lab-ssh` marcado
como crítico en el inventario.

**1. Investigar.** El playbook consulta los logs, guarda cada resultado como evidencia y
recomienda escalar: hubo un acceso exitoso después de los fallos y el activo es crítico. Sin
confirmación de autorización, la clasificación queda `inconclusive`: la herramienta no supone.

<img src="docs/img/cli-investigate.svg" alt="VIGIL en vigil investigate: caso INC-00001 analizado, tres consultas con su evidencia y dos motivos de escalamiento" width="100%">

**2. Revisar.** El analista confirma que el acceso no estaba autorizado, corrige la clasificación
y la severidad con su justificación, y escala el caso. La corrección queda en el ledger.

<img src="docs/img/cli-review.svg" alt="VIGIL en vigil review: evaluación corregida a true_positive con severidad alta y caso escalado" width="100%">

**3. Verificar.** La cadena del ledger, los originales y la firma Ed25519 de la versión final
se comprueban de nuevo.

<img src="docs/img/cli-verify.svg" alt="VIGIL en vigil verify: cadena del ledger, dos artefactos y firma de la versión final verificados" width="100%">

**4. Informe.** PDF con las 15 secciones: cada hallazgo cita su evidencia y su entrada del
ledger, cada original aparece con su SHA-256 y los IOC salen desactivados (`auth[.]log`).

<table>
  <tr>
    <td width="50%"><img src="docs/img/informe-resumen.png" alt="Primera página del informe PDF: información del documento, resumen ejecutivo y clasificación"></td>
    <td width="50%"><img src="docs/img/informe-evidencias.png" alt="Página del informe PDF con hallazgos, referencias de evidencia y originales con su SHA-256"></td>
  </tr>
</table>

## Inicio rápido

### Con pip y Docker

```bash
pip install git+https://github.com/jerkey06/vigil.git
vigil init      # configura y prepara PostgreSQL en Docker (contenedor vigil-db)
vigil doctor    # comprueba que todo esté listo
vigil demo      # investiga un caso sintético de fuerza bruta en segundos
```

### Con Docker Compose

```bash
git clone https://github.com/jerkey06/vigil.git vigil
cd vigil
cp .env.example .env                  # cambia las contraseñas
docker compose up -d --wait db        # PostgreSQL 18 en 127.0.0.1
docker compose run --rm --build app   # aplica migraciones y abre la CLI
```

### Para desarrollo

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e . --group dev                        # pip 25.1 o superior
pytest && ruff check . && lint-imports
```

Los requisitos completos están en la [guía de usuario](docs/guia-usuario.md#1-instalación).

## Uso

El ejecutable principal es `vigil`. Consulta la [guía de actualización](docs/guia-usuario.md#actualizar-una-instalación-anterior) para migrar desde una instalación anterior.

```bash
# 1. Contexto: inventario de activos y catálogo ATT&CK oficial de MITRE
vigil assets import inventario.csv
vigil attack load enterprise-attack.json

# 2. Investigar una alerta con sus logs
vigil investigate alerta.json --log auth.log
vigil cases
vigil timeline INC-00001

# 3. Revisar: corregir, escalar o aprobar
vigil review INC-00001
vigil review INC-00001 --clasificacion true_positive --motivo "Acceso no autorizado confirmado"
vigil review INC-00001 --escalar --motivo "Cuenta comprometida"

# 4. Informe firmado y verificación de integridad
vigil keygen ~/.config/vigil/firma.pem
vigil report INC-00001 --format pdf --language es --output informe.pdf
vigil verify INC-00001
```

Una alerta es un JSON pequeño (ejemplo sintético):

```json
{
  "alert_category": "authentication_failure",
  "source": "sensor-sintetico",
  "rule": "Ráfaga de fallos SSH con acceso posterior",
  "source_ip": "203.0.113.31",
  "target_account": "operador",
  "target_host": "lab-ssh",
  "window": { "start": "2026-10-02T12:00:00Z", "end": "2026-10-02T12:01:00Z" }
}
```

<details>
<summary><b>Todos los comandos de la CLI</b></summary>

| Comando | Qué hace |
| --- | --- |
| `vigil` | Sesión interactiva sobre un caso (`/ayuda`) |
| `vigil investigate` | Crea un caso y ejecuta el playbook de la alerta |
| `vigil cases` | Lista los casos |
| `vigil timeline` | Eventos del caso por hora UTC, con la hora original de cada fuente |
| `vigil review` | Corrige la evaluación, aprueba, escala o pide más investigación |
| `vigil corrections` | Correcciones de los analistas y patrones recurrentes |
| `vigil report` | Exporta el informe (JSON, PDF o DOCX; `es` o `en`) |
| `vigil verify` | Verifica la cadena del ledger, los originales y la firma |
| `vigil keygen` | Crea la clave Ed25519 de firma |
| `vigil analyze` | Analiza una captura o un correo |
| `vigil reputation` | Reputación de un IOC en los proveedores activados |
| `vigil playbooks` | Playbooks disponibles |
| `vigil attack` | Catálogo MITRE ATT&CK versionado |
| `vigil assets` | Inventario de activos |
| `vigil llm` | Prueba un modelo fuera de cualquier caso |
| `vigil api` | API local en `http://127.0.0.1:8765/api/v1` |

</details>

<details>
<summary><b>Secciones del informe</b></summary>

1. Información del documento
2. Resumen ejecutivo
3. Clasificación del incidente
4. Detalles del incidente
5. Activos afectados
6. Indicadores de compromiso
7. Mapeo MITRE ATT&CK
8. Línea de tiempo
9. Hallazgos de investigación
10. Evidencias
11. Evaluación de impacto
12. Recomendaciones
13. Notas de escalamiento
14. Limitaciones de la investigación
15. Conclusión

</details>

## Playbooks incluidos

| Categoría de alerta | Playbook | Escala cuando |
| --- | --- | --- |
| `authentication_failure` | `brute-force` | Hay un acceso exitoso después de los fallos, o el activo es de criticidad alta o crítica |
| `suspicious_powershell` | `suspicious-powershell` | Hay coincidencias Sigma de severidad alta, o el activo es de criticidad alta o crítica |
| `malware_hash` | `malware-hash` | El hash se ejecutó, su reputación maliciosa está corroborada, o el activo es de criticidad alta o crítica |
| `suspicious_network_connection` | `suspicious-network-connection` | La captura muestra beaconing, DNS anómalo o volumen de salida inusual |
| `phishing` | `phishing` | El remitente no coincide o falla DMARC |

Los playbooks son YAML declarativos. Solo pueden usar herramientas locales aprobadas (nunca
acciones de respuesta) y [es fácil añadir uno](docs/extension.md#4-playbook).

## Fuentes de datos admitidas

| Tipo | Formatos |
| --- | --- |
| Linux | `auth.log`, syslog (BSD e ISO 8601) y journal en JSON |
| Windows | Security, Sysmon y PowerShell Operational (`.evtx` o XML exportado) |
| Web | Common y Combined Log Format |
| Aplicaciones | JSON y CSV estructurados |
| SIEM | Alertas de Wazuh exportadas en JSON |
| Red | PCAP y PCAPNG (hasta 500 MB) |
| Correo | `.eml`: cabeceras, autenticación, enlaces y adjuntos, sin abrirlos nunca |

Todo se normaliza a eventos al estilo OCSF. Cada evento conserva un puntero a su línea o
registro original y la zona horaria con la que se interpretó.

## Seguridad y privacidad

VIGIL procesa datos hostiles por definición, así que está diseñado para que ni los datos ni
el modelo puedan tomar el control:

- **Sin acciones destructivas.** Las herramientas son de lectura y análisis. No existe ninguna
  herramienta que bloquee, borre o aísle.
- **Inyección de instrucciones.** El contenido de logs, correos y alertas es solo dato. Los
  escenarios adversariales de inyección forman parte de la evaluación.
- **Ledger inalterable.** El rol de la aplicación solo puede insertar y leer en el ledger, así
  que ni la propia aplicación puede reescribir la historia de un caso.
- **Salidas controladas:**
  - las IP privadas y los dominios internos nunca se consultan fuera;
  - una URL con parámetros necesita aprobación del analista;
  - nunca se envían archivos a proveedores externos.
- **Secretos fuera del código y de la base.** Las claves viven en variables de entorno y se
  redactan en los logs. gitleaks revisa cada PR.
- **API solo en loopback,** con token de 32 caracteres o más, sin CORS y con validación de `Host`.

¿Encontraste una vulnerabilidad? Repórtala de forma privada, como explica [SECURITY.md](SECURITY.md).

## Calidad y evaluación

- **Pruebas:** más de 650 con pytest contra PostgreSQL real.
- **Contratos de arquitectura:** import-linter impide que la CLI o la API se salten la capa de
  aplicación y que las herramientas importen el LLM.
- **Licencias:** la CI rechaza cualquier dependencia de ejecución GPL o AGPL. La revisión
  completa está en [docs/licencias-terceros.md](docs/licencias-terceros.md).
- **Escenarios sintéticos:** 25 en [`evals/`](evals/): un trío malicioso, benigno e inconcluso por
  playbook, una inyección en logs, una prueba de humo y ocho adversariales:
  - logs incompletos;
  - eventos contradictorios;
  - IOC falso;
  - archivos malformados;
  - fuentes caídas;
  - inyección en la alerta;
  - marcas de tiempo inconsistentes;
  - sin resultados.

  La CI los ejecuta tres veces, y el arnés aprueba y firma cada caso analizado.
- **Rendimiento** medido ([detalle](docs/rendimiento-h5-11.md)):
  - PCAP de 500 MB analizado;
  - un millón de eventos en un caso (~6 800 eventos/s);
  - tres investigaciones simultáneas.

## Arquitectura

Monolito modular en Python 3.12 con capas estrictas:

```text
vigil_investigate/
├── cli/        Typer + Rich         ┐ solo pueden importar app y domain
├── api/        FastAPI local         ┘
├── app/        casos de uso (investigar, revisar, informar, verificar…)
├── core/       motor: estados, playbooks, ingesta, evaluación, límites, LLM
├── domain/     modelos Pydantic sin dependencias internas
├── playbooks/  YAML versionados + esquema y condiciones
├── tools/      logs, sigma, mitre, intel, email, pcap (no conocen al LLM)
├── evidence/   ledger, almacén de originales, firma Ed25519
├── reporting/  JSON, PDF (ReportLab), DOCX (docxtpl)
├── llm/        OpenRouter y modelos locales, con grabación y reproducción
├── storage/    SQLAlchemy Core + migraciones Alembic
└── pcap/       worker de TShark aislado
```

**Stack:**
- Pydantic v2;
- SQLAlchemy Core sobre PostgreSQL 18 (psycopg 3), con migraciones Alembic;
- Typer y Rich para la CLI, FastAPI y Uvicorn para la API;
- ReportLab y docxtpl para los informes, cryptography para la firma.

El razonamiento detrás de cada decisión está en el [diseño técnico](docs/diseno-tecnico.md).

## Configuración

Todo se configura con variables de entorno; [`.env.example`](.env.example) es el punto de
partida.

| Variable | Para qué |
| --- | --- |
| `VIGIL_DATABASE_URL` | Conexión a PostgreSQL |
| `VIGIL_ARTIFACT_DIR` | Almacén de originales |
| `VIGIL_DATA_POLICY` | `local`, `remote_pseudonymized` o `remote` |
| `VIGIL_LLM_PROVIDER`, `VIGIL_LLM_MODEL` | `openrouter` o `local`, y el modelo |
| `VIGIL_INTEL_PROVIDERS` | `otx`, `virustotal` o ambos (vacío: ninguno) |
| `VIGIL_SIGNING_KEY` | Clave Ed25519 que firma los casos aprobados |
| `VIGIL_API_TOKEN` | Token de la API local |

`vigil init` pregunta lo necesario, comprueba las claves y el modelo, y guarda los ajustes en
un `config.toml` de usuario y los secretos en el llavero del sistema (`vigil secret set` los
cambia uno a uno). Después, `vigil config set` o `/config` en la sesión cambian cualquier
ajuste, y `vigil doctor` comprueba que todo esté listo y propone el arreglo de cada fallo. La
lista completa y el formato del archivo están en la
[guía de usuario](docs/guia-usuario.md#2-configuración).

## Hoja de ruta

El desarrollo sigue los hitos H0–H5 del [plan de desarrollo](docs/plan-desarrollo.md). Los hitos
del MVP están completos:

- [x] **H0, decisiones previas:** licencia, proveedores, datos y retención.
- [x] **H1, base:** ledger, almacén de originales, máquina de estados y proveedores de LLM.
- [x] **H2, primer caso completo:** fuerza bruta de extremo a extremo.
- [x] **H3, enriquecimiento:** PowerShell y malware por hash, con Sigma, ATT&CK e inteligencia.
- [x] **H4, red y correo:** conexión sospechosa y phishing.
- [x] **H5, reporte final:** revisión humana, firma, inventario de activos, API local, pruebas
  adversariales, rendimiento y documentación.

Siguiente hito, en el [plan de experiencia de uso](docs/plan-experiencia.md):

- [ ] **H6, experiencia de uso:** salir de la fase de pre-lanzamiento.
  - Instalación con un comando (`uvx --from vigil-investigate vigil`) y asistente `vigil init` para
    claves de API, idioma, apariencia y modelo.
  - Sesión conversacional en lenguaje natural, con las mismas reglas de evidencia, permisos y
    política de datos.
  - Terminal con temas, autocompletado, render de herramientas y barra de estado.

Pendiente:

- [ ] Interfaz web y sesión conversacional en la API.
- [ ] Autenticación de analistas y trabajo multiusuario.
- [ ] Más conectores de SIEM e inteligencia.
- [ ] Mostrar el autor de cada regla Sigma junto a su coincidencia en el informe exportado.

## Contribuir

¡Las contribuciones son bienvenidas!

1. Lee [CONTRIBUTING.md](CONTRIBUTING.md) y la [guía de extensión](docs/extension.md).
2. Abre una issue o toma una existente.
3. Usa una rama y un PR por tarea; la CI debe quedar en verde.

**Regla de oro:** solo datos sintéticos o públicos en el repositorio. Nunca subas logs, capturas
ni correos reales de una organización.

## Licencia y avisos

Publicado bajo la licencia [Apache-2.0](LICENSE). Consulta [NOTICE](NOTICE) para los avisos de
terceros:

- **Reglas de SigmaHQ:** licencia Detection Rule License 1.1.
- **MITRE ATT&CK®:** © The MITRE Corporation, reproducido con su permiso.
- **TShark:** GPL-2.0-or-later; solo se usa como proceso externo en la imagen opcional del
  sandbox.

VIGIL es una herramienta de apoyo a la investigación. No sustituye el criterio de un
analista ni constituye asesoría legal o de cumplimiento.
