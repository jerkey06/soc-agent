"""Caso de uso: probar un modelo con un mensaje (vigil llm), fuera de cualquier caso.

Sirve para comparar modelos de OpenRouter antes de usarlos en investigaciones. Lo que se
escribe sale al proveedor: usa solo datos sintéticos.
"""

from vigil_investigate.llm import provider_from_env
from vigil_investigate.llm.base import LLMResponse, Message


def try_model(text: str, model: str | None = None, system: str | None = None) -> LLMResponse:
    messages = [Message(role="system", content=system)] if system else []
    messages.append(Message(role="user", content=text))
    return provider_from_env(model).complete(messages)
