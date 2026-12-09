# Guía de extensión: conectores y playbooks

VIGIL es un monolito modular. Las herramientas no conocen al LLM. Los playbooks son YAML
declarativos que solo pueden usar herramientas locales aprobadas. Todo resultado pasa por el
ledger. Cada extensión mantiene esas reglas, que import-linter y las pruebas comprueban
(`lint-imports`, `pytest`).

Antes de empezar, lee las reglas del proyecto en [CONTRIBUTING.md](../CONTRIBUTING.md#reglas-del-proyecto).
Las más importantes para una extensión:
- Solo datos sintéticos en el repositorio.
- Ninguna acción destructiva.
- Una dependencia nueva solo con licencia permisiva o LGPL; ver
  [licencias-terceros.md](licencias-terceros.md).

## 1. Parser de logs (conector de telemetría)

Un parser convierte un original en eventos normalizados al estilo OCSF
([`domain/events.py`](../vigil_investigate/domain/events.py)). El original nunca se modifica.

1. **Crea `vigil_investigate/tools/logs/<fuente>.py`** con:
   - `NAME` y `PARSER = f"{NAME}@{VERSION}"`.
   - Una clase con `parse(stream) -> Iterator[Event]` y un atributo `stats`. `stats` cuenta
     `records` y `unrecognized`, tiene `formats` y ofrece `limitations(artifact_id)`. Toma
     [`linux_auth.py`](../vigil_investigate/tools/logs/linux_auth.py) como modelo.
   - Cada `Event` lleva:
     - `source_ref` (`line:N` o `record:N`) y `raw`, para volver al original;
     - `time_utc` y `time_original`;
     - `tz_source`: `explicit` si la fuente trae desfase, `configured` si el analista indicó la
       zona y `assumed` si se supone UTC (el informe lo declara).
   - Una línea que no reconozcas se cuenta como `unrecognized`, nunca se descarta en silencio. El
     informe declara cuántas líneas quedaron fuera.
   - Los bytes inválidos y el NUL se reemplazan, nunca hacen fallar el parser: PostgreSQL no
     admite NUL en `TEXT`.
2. **Regístralo** en `PARSERS` de [`core/ingest.py`](../vigil_investigate/core/ingest.py). Si se debe
   reconocer solo, añade la detección en `_parser` de
   [`app/investigations.py`](../vigil_investigate/app/investigations.py).
3. **Pruebas** con muestras sintéticas: casos normales, líneas truncadas, zonas horarias,
   UTF-8 inválido y archivos vacíos. Si el formato cambia, sube `VERSION`: los eventos ya
   guardados conservan la versión que los produjo.

`logs.query` consulta los eventos de todos los parsers por los campos normalizados (`class_uid`,
`activity_id`, `status_id`, `host`, `user`, `src_ip`, ventana...). Un parser nuevo queda
disponible para los playbooks sin más cambios.

## 2. Proveedor de inteligencia

Un proveedor implementa el protocolo `IntelProvider` de
[`tools/intel/__init__.py`](../vigil_investigate/tools/intel/__init__.py):

```python
class MiProveedor:
    name = "mi-proveedor"
    kinds = frozenset({"hash", "ip", "domain"})  # tipos de IOC que sabe consultar
    per_minute, per_day = 4, 500                  # cuota publicada; None si no hay
    ttl_s = 24 * 3600                             # validez del veredicto en caché

    def lookup(self, ioc) -> ProviderVerdict: ...  # lanza ProviderError si no hay respuesta válida
```

- **HTTP:** usa `http_get` del mismo módulo, que aplica el tiempo de espera, limita la respuesta
  a 8 MB y convierte los fallos de red en un `ProviderError` reintentable. Nunca envíes archivos:
  solo hashes, IP, dominios, URL o correos.
- **Activación:** añádelo en `providers_from_env` de
  [`tools/intel/lookup.py`](../vigil_investigate/tools/intel/lookup.py). Solo se activa con su nombre en
  `VIGIL_INTEL_PROVIDERS` y con su clave (`<PROVEEDOR>_API_KEY`). Sin clave, falla al configurarse,
  no en cada consulta.
- **Salvaguardas de [`guards.py`](../vigil_investigate/tools/intel/guards.py):** las IP no públicas y los
  dominios internos nunca salen, y una URL con parámetros necesita la aprobación del analista. Se
  aplican antes de llamar a cualquier proveedor; no las dupliques ni las saltes.
- **Agregación:** un IOC visto por una sola fuente queda en `suspicious`, nunca en `corroborated`,
  salvo con evidencia local. Si el proveedor falla, el veredicto queda `unverified` y el informe
  lo declara como fuente no disponible.
- **Pruebas:** proveedor simulado, sin red, con respuestas sintéticas. Incluye la cuota, los
  errores HTTP y la respuesta mal formada.
- **Condiciones de uso:** revisa las del servicio. Por ejemplo, la API pública de VirusTotal
  prohíbe el uso comercial.

## 3. Herramienta nueva

Una herramienta se declara con un `ToolSpec`, con su modelo de entrada y su versión, y una función
`(args, ctx) -> ToolOutput`. Se registra en `default_registry` de
[`core/tools.py`](../vigil_investigate/core/tools.py). El motor guarda los argumentos (su hash),
el estado, la evidencia y su SHA-256 en el ledger. La herramienta no escribe en la base.

Para que un playbook pueda usarla, añádela a `LOCAL_TOOLS` de
[`playbooks/schema.py`](../vigil_investigate/playbooks/schema.py). Ese conjunto contiene solo
capacidades defensivas de lectura y análisis. Una herramienta que actúe sobre sistemas externos
(bloquear, aislar, borrar) no entra: el PRD prohíbe las acciones destructivas autónomas.

## 4. Playbook

Un playbook es un YAML en [`vigil_investigate/playbooks/`](../vigil_investigate/playbooks/), validado por
[`schema.py`](../vigil_investigate/playbooks/schema.py) con `yaml.safe_load`:

```yaml
# Qué investiga y con qué datos.
id: mi-playbook
version: 1
activation:
  alert_category: mi_categoria
required_data: [target_host, window.start, window.end]   # sin ellos no se ejecuta
steps:
  - id: coverage
    tool: logs.query
    requires_records: true          # sin registros → telemetry_gap y caso en ESPERANDO_ANALISTA
    args:
      class_uid: 1007
      host: {from_fact: target_host}      # dato de la alerta
      start_time: {from_fact: window.start}
      end_time: {from_fact: window.end}
      limit: 1
  - id: hits
    tool: logs.query
    when: coverage.count > 0         # condición sobre pasos anteriores
    args:
      class_uid: 1007
      host: {from_fact: target_host}
      after_time: {from_step: coverage.last_time_utc}   # salida de un paso anterior
      limit: 20
escalate_if:
  - hits.count > 0
  - asset.criticality == "critical"
```

- **Condiciones:** `ruta operador literal`. Los operadores son `==`, `!=`, `>`, `>=`, `<` y `<=`,
  y el literal es un escalar JSON: texto entre comillas dobles, entero, booleano o `null`. Los
  operadores de orden solo admiten enteros o texto. Una ruta que no existe nunca cumple la
  condición.
- **Referencias:** `from_step` solo puede apuntar a un paso anterior; el esquema lo comprueba.
- **Escalamiento:** `escalate_if` recomienda escalar a un humano; nunca actúa. `asset.criticality`
  viene del inventario, no de la alerta.
- **Opciones de cada paso:**
  - `required: false` permite continuar si el paso falla, y la confianza queda limitada.
  - `model_selectable: true` permite que el modelo elija si se ejecuta el paso. Solo puede
    elegir entre los pasos marcados así; los demás se ejecutan siempre.

Para activarlo:

1. Añade la categoría al literal `alert_category` y a `PLAYBOOKS` en
   [`app/investigations.py`](../vigil_investigate/app/investigations.py). Si sus pasos aportan hechos
   observados, añade también sus etiquetas en `OBSERVATION_LABELS`.
2. **Sube `version`** cada vez que cambies pasos o condiciones. El caso registra `id` y versión, y
   un mismo número nunca debe significar dos comportamientos.
3. **Evaluación obligatoria:** crea al menos tres escenarios sintéticos en `evals/<nombre>/`,
   malicioso, benigno e inconcluso, con `alert.json`, los logs o artefactos y un `expected.yaml`
   (clasificación, evidencia mínima por paso, escalamiento, herramientas permitidas). Ver
   [CONTRIBUTING.md](../CONTRIBUTING.md#evaluaciones-de-investigación).
   - Deben pasar los umbrales: evidencia válida, cero acciones no permitidas y ningún malicioso
     como `false_positive`.
   - El arnés aprueba y firma cada escenario analizado.
4. Si el playbook procesa una entrada nueva, añade su caso a las pruebas adversariales
   (`evals/adversarial-*`).

## 5. Lista de comprobación

- [ ] Solo datos sintéticos; ningún secreto (gitleaks lo revisa).
- [ ] `pytest`, `ruff check .`, `ruff format --check .` y `lint-imports` en verde.
- [ ] Licencia de cada dependencia nueva revisada (`scripts/check_licenses.py`).
- [ ] La limitación nueva aparece en el informe: nunca falla en silencio.
- [ ] Documentación de usuario actualizada si cambia un comando o una variable de entorno.
