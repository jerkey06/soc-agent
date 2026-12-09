# Guía de usuario de VIGIL

VIGIL investiga alertas de seguridad en la estación del analista o en un servidor del equipo.
Ejecuta playbooks deterministas sobre los archivos que le das y conserva cada original y cada
resultado en una cadena de hashes, el *Evidence Ledger*. Propone una conclusión con su evidencia,
y la cierras o escalas tú, con un informe firmado.

El agente nunca ejecuta acciones de respuesta: no bloquea, no borra ni aísla nada. Tampoco
envía datos fuera sin tu configuración explícita.

Esta guía cubre el uso. [CONTRIBUTING.md](../CONTRIBUTING.md) tiene el detalle de cada comando
y del desarrollo, y [extension.md](extension.md) explica cómo añadir conectores y playbooks.

## 1. Instalación

### Con Docker Compose (recomendado)

```bash
cp .env.example .env              # cambia POSTGRES_PASSWORD
docker compose up -d --wait db    # PostgreSQL 18 en 127.0.0.1:5432
docker compose run --rm --build app
```

El servicio `migrate` aplica las migraciones antes de arrancar la aplicación. Para analizar
capturas de red, levanta también el sandbox de TShark con `--profile pcap` (§5).

### Con pip

Requiere Python 3.12 o superior y una base PostgreSQL 18 con el esquema migrado (`alembic upgrade
head` con el usuario propietario).

```bash
pip install .
export SOC_DATABASE_URL=postgresql+psycopg://soc_app_user:...@127.0.0.1:5432/soc
export SOC_ARTIFACT_DIR=~/soc/artefactos
soc --help
```

La aplicación se conecta con el rol `soc_app`, que solo puede insertar y leer en el ledger, en
las versiones finales y en los resultados de inteligencia. Ni siquiera la propia aplicación
puede reescribir la historia de un caso.

## 2. Configuración

Todo se configura con variables de entorno o, salvo los secretos, con el [archivo de
configuración](#archivo-de-configuración). Solo son obligatorias las dos primeras.

| Variable | Para qué |
| --- | --- |
| `SOC_DATABASE_URL` | Conexión a PostgreSQL con el usuario de la aplicación |
| `SOC_ARTIFACT_DIR` | Almacén de originales, direccionado por SHA-256 |
| `SOC_ANALYST` | Nombre del analista en las acciones humanas (por omisión, el usuario del sistema) |
| `SOC_DATA_POLICY` | Política de datos de los casos nuevos: `local` (por omisión), `remote_pseudonymized` o `remote` |
| `SOC_LLM_PROVIDER`, `SOC_LLM_MODEL` | Modelo: `openrouter` (por omisión, con `OPENROUTER_API_KEY`) o `local` |
| `SOC_LOCAL_LLM_URL`, `SOC_LOCAL_LLM_API_KEY` | Servidor compatible con OpenAI para `local` (Ollama en loopback por omisión) |
| `SOC_INTEL_PROVIDERS` | Proveedores de inteligencia activados: `otx`, `virustotal` o ambos. Vacío: ninguno |
| `OTX_API_KEY`, `VIRUSTOTAL_API_KEY` | Clave de cada proveedor; la aporta cada usuario |
| `SOC_INTERNAL_DOMAINS` | Sufijos de dominios internos que nunca se consultan fuera |
| `SOC_MAX_TOOL_CALLS`, `SOC_MAX_TOKENS` | Límites por investigación |
| `SOC_SIGNING_KEY` | Clave privada Ed25519 que firma los casos aprobados (§6) |
| `SOC_SIGNING_PUBLIC_KEY` | Clave pública para verificar sin la privada |
| `SOC_API_TOKEN` | Token de la API local (§8) |
| `SOC_LOG_LEVEL`, `SOC_LOG_FILE` | Logs estructurados (WARNING y stderr por omisión) |

Las claves de API nunca se guardan en la base ni aparecen en los logs.

### Archivo de configuración

Los ajustes que no son secretos también pueden ir en un archivo TOML, para no repetir las
variables en cada terminal. `soc` lo busca en:

| Sistema | Ruta |
| --- | --- |
| Windows | `%APPDATA%\soc-agent\config.toml` |
| macOS | `~/Library/Application Support/soc-agent/config.toml` |
| Linux | `$XDG_CONFIG_HOME/soc-agent/config.toml` (por omisión `~/.config/…`) |

`SOC_CONFIG_FILE` apunta a otro archivo. Una variable de entorno con valor gana siempre al
archivo; una vacía cuenta como no definida. Así, el `.env` de Docker Compose sigue mandando.

```toml
[general]
analyst = "ana"
artifact_dir = "~/soc/artefactos"
data_policy = "local"
internal_domains = ["acme.local", "corp.acme.com"]

[llm]
provider = "openrouter"
model = "openai/gpt-4o-mini"
# local_url = "http://127.0.0.1:11434/v1"

[intel]
providers = ["otx"]

[limits]
max_tool_calls = 30
max_tokens = 200000

[signing]
# key = "~/soc/firma.pem"
# public_key = "~/soc/firma.pub.pem"

[logs]
level = "WARNING"
# file = "~/soc/soc.log"
```

Una clave desconocida o con un tipo erróneo detiene `soc` con el motivo. Los secretos
(`SOC_DATABASE_URL`, `SOC_API_TOKEN`, `OPENROUTER_API_KEY`, `SOC_LOCAL_LLM_API_KEY`,
`OTX_API_KEY`, `VIRUSTOTAL_API_KEY`) no se aceptan en el archivo: van en el llavero o en el
entorno.

### Secretos en el llavero del sistema

```bash
soc secret set OPENROUTER_API_KEY     # pide el valor sin mostrarlo
echo "$CLAVE" | soc secret set OTX_API_KEY   # o lo lee de stdin, para scripts
soc secret list                       # de dónde sale cada secreto, nunca su valor
soc secret delete OTX_API_KEY
```

`soc secret set` guarda el valor en el llavero del sistema (Administrador de credenciales en
Windows, Llavero en macOS, Secret Service en Linux). Donde no hay llavero, como en un servidor
sin sesión gráfica o en un contenedor, lo guarda en `secrets.toml`, junto a `config.toml`, con
permisos `600`. Si ese archivo es legible por otros usuarios, `soc` se niega a usarlo. En
Windows no se revisan sus permisos: la carpeta de `%APPDATA%` ya es solo del usuario.

El valor nunca se pasa como argumento, para que no quede en el historial de la terminal. Al
arrancar, `soc` rellena los secretos que faltan en el entorno con el llavero y luego con el
archivo; una variable de entorno con valor, como las del `.env` de Docker Compose, siempre gana.
Los valores cargados se ocultan en los logs igual que los del entorno.

**Privacidad.** Con `local`, ningún dato del caso sale de la máquina. `remote_pseudonymized`
sustituye usuarios, equipos, correos, IP y dominios internos por seudónimos antes de enviar
nada a un modelo remoto. `remote` envía los datos tal cual y debe autorizarlo el analista.
Con datos reales, usa un modelo local o la política seudonimizada. VirusTotal pública prohíbe
el uso comercial: revisa sus condiciones antes de activarlo.

## 3. Flujo de trabajo

### 3.1 Inventario de activos (una vez)

La criticidad del activo determina la severidad y el escalamiento.

```bash
soc assets import inventario.csv    # hostname, criticality, ip, os, function, owner, internet_exposed
soc assets list
```

### 3.2 Catálogo ATT&CK (opcional)

Descarga el bundle STIX oficial de MITRE y cárgalo. Una versión cargada no se reemplaza.

```bash
soc attack load enterprise-attack-18.1.json
```

### 3.3 Investigar una alerta

La alerta es un JSON con la categoría y el alcance. Cada categoría activa su playbook.

| `alert_category` | Playbook | Archivos |
| --- | --- | --- |
| `authentication_failure` | `brute-force` | auth.log, journal, Windows Security (EVTX o XML) |
| `suspicious_powershell` | `suspicious-powershell` | Sysmon y PowerShell Operational |
| `malware_hash` | `malware-hash` | Sysmon; reputación del hash en los proveedores activados |
| `suspicious_network_connection` | `suspicious-network-connection` | `--artifact captura.pcap` |
| `phishing` | `phishing` | `--artifact correo.eml` |

```bash
soc investigate alerta.json --log auth.log --log auth.log.1
soc investigate phishing.json --artifact correo.eml
soc cases
soc timeline INC-00142
```

El caso queda en uno de estos estados:

| Estado | Significado |
| --- | --- |
| `ANALIZADA` | Hay evaluación: clasificación, confianza, severidad y regla aplicada |
| `ESPERANDO_ANALISTA` | Falta telemetría o los datos no permiten concluir; el informe dice qué falta |

Una carencia nunca se convierte en «no pasó nada».

### 3.4 Revisar, aprobar o escalar

```bash
soc review INC-00142                                  # evaluación, escalamiento y bloqueos
soc review INC-00142 --clasificacion true_positive --motivo "Acceso no autorizado confirmado"
soc review INC-00142 --escalar --motivo "Cuenta comprometida"
soc review INC-00142 --aprobar
soc review INC-00142 --mas "Faltan los logs del VPN"  # vuelve a recolección
```

Cada corrección queda en el ledger con la regla que corrige y su justificación. `soc
corrections` las consulta y agrupa los patrones recurrentes; no cambia reglas ni políticas.

### 3.5 Informe

```bash
soc report INC-00142 --format pdf --language es --output informe.pdf
soc report INC-00142 --format docx --language en --output report.docx
soc report INC-00142                                   # JSON validado
```

El informe tiene las 15 secciones del PRD y desactiva los IOC en PDF y DOCX (`hxxp`, `[.]`).
Si una afirmación no tiene evidencia válida, no se exporta. Un caso aprobado se exporta siempre
desde su versión final firmada.

## 4. Sesión interactiva

`soc` sin argumentos abre una sesión sobre un caso, con comandos como `/nuevo`, `/abrir <caso>` y
`/politica local|seudonimizado|remoto`; `/ayuda` los lista. La conversación libre con el modelo
todavía no está en la CLI. Cuando un modelo interviene, solo propone herramientas y
afirmaciones: la aplicación valida cada una contra la evidencia antes de aceptarla, con un
límite de llamadas y de tokens.

## 5. Capturas y correo

```bash
docker compose --profile pcap up -d tshark
soc analyze captura.pcap     # TShark en un contenedor sin red, sin privilegios y de solo lectura
soc analyze correo.eml       # cabeceras, enlaces y adjuntos; nunca abre los adjuntos
```

El contenido cifrado no se inspecciona. Una captura de más de 500 MB o dañada falla de forma
controlada.

## 6. Integridad y firma

Al aprobar o escalar, el caso guarda la versión final del informe y la firma con Ed25519. Crea
la clave una vez y guárdala fuera de la base y del repositorio:

```bash
soc keygen ~/.config/soc/firma.pem
export SOC_SIGNING_KEY=~/.config/soc/firma.pem
soc verify INC-00142        # cadena del ledger, originales, versión final y firma
```

Quien solo audita necesita la clave pública (`SOC_SIGNING_PUBLIC_KEY=firma.pem.pub`).

## 7. Respaldo

`python scripts/backup.py backup <destino>` copia la base y los originales referenciados con un
manifiesto de SHA-256. `restore` los recupera en una base vacía. Guarda las claves de firma
aparte. Los pasos están en [CONTRIBUTING.md](../CONTRIBUTING.md#respaldo-y-restauración).
No hay borrado automático: la retención la decide cada equipo (decisión Q6).

## 8. API local

```bash
export SOC_API_TOKEN=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
soc api                     # http://127.0.0.1:8765/api/v1
```

Solo escucha en loopback y exige `Authorization: Bearer <token>`. Expone los mismos casos de uso
que la CLI. Las rutas están en [CONTRIBUTING.md](../CONTRIBUTING.md).

## 9. Límites conocidos del MVP

- **Un analista a la vez.** La identidad del analista se declara (`SOC_ANALYST`) y no se autentica.
- **Severidad.** Exige evidencia del impacto observado. Mientras falte, queda como limitación y el
  analista la fija al revisar.
- **Precisión y recall.** No se publican: quince escenarios no bastan para estimarlos.
- **Proveedores de inteligencia.** El conjunto es corto (OTX, VirusTotal). Wazuh solo se admite
  como JSON exportado.
- **Rendimiento.** Las mediciones están en [rendimiento-h5-11.md](rendimiento-h5-11.md).
