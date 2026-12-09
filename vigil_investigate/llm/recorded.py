"""Proveedor grabado: graba respuestas reales una vez y las repite en las pruebas.

RecordingProvider envuelve un proveedor real y añade cada respuesta a un JSONL;
ReplayProvider las sirve por la clave de la petición (request_key), así que las pruebas del
flujo con LLM son deterministas, gratis y sin red. Graba solo con datos sintéticos.
"""

import json
from collections import defaultdict, deque
from collections.abc import Sequence
from pathlib import Path

from pydantic import BaseModel

from vigil_investigate.llm.base import (
    LLMError,
    LLMProvider,
    LLMResponse,
    Message,
    ToolDef,
    request_key,
)


class RecordingProvider:
    def __init__(self, inner: LLMProvider, path: Path) -> None:
        self.inner = inner
        self.path = path
        self.name = inner.name
        self.model = inner.model
        self.remote = inner.remote

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef] = (),
        response_schema: type[BaseModel] | None = None,
    ) -> LLMResponse:
        response = self.inner.complete(messages, tools, response_schema)
        line = {
            "key": request_key(messages, tools, response_schema),
            "response": response.model_dump(mode="json"),
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
        return response


class ReplayProvider:
    name = "replay"
    remote = False  # repite respuestas guardadas: no envía nada

    def __init__(self, path: Path) -> None:
        self.model = f"grabación:{path.name}"
        # Peticiones idénticas repetidas se sirven en el orden en que se grabaron.
        self._queues: dict[str, deque[LLMResponse]] = defaultdict(deque)
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                self._queues[item["key"]].append(LLMResponse.model_validate(item["response"]))
            except (ValueError, KeyError) as e:
                raise ValueError(f"{path}: línea {n} no es una grabación válida ({e})") from None

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef] = (),
        response_schema: type[BaseModel] | None = None,
    ) -> LLMResponse:
        key = request_key(messages, tools, response_schema)
        queue = self._queues.get(key)
        if not queue:
            raise LLMError(f"no hay respuesta grabada para la petición {key[:12]}…")
        return queue.popleft()
