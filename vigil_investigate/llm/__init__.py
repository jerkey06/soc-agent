"""Interfaz LLMProvider y adaptadores de proveedores."""

import os

from vigil_investigate.llm.base import LLMError, LLMProvider
from vigil_investigate.llm.local import DEFAULT_URL, LocalProvider
from vigil_investigate.llm.openrouter import OpenRouterProvider
from vigil_investigate.settings import get_env

PROVIDERS = ("openrouter", "local")


def provider_from_env(
    model: str | None = None,
    *,
    max_tokens: int | None = None,
    temperature: float | None = None,
) -> LLMProvider:
    """VIGIL_LLM_PROVIDER (openrouter por defecto), VIGIL_LLM_MODEL y la clave del proveedor.

    Con "local": VIGIL_LOCAL_LLM_URL (Ollama en loopback por defecto) y, si el servidor la
    pide, VIGIL_LOCAL_LLM_API_KEY."""
    name = get_env("VIGIL_LLM_PROVIDER", "openrouter")
    model = model or get_env("VIGIL_LLM_MODEL")
    if not model:
        raise LLMError("Falta VIGIL_LLM_MODEL (p. ej. openai/gpt-4o-mini o llama3.1:8b)")
    if name == "local":
        try:
            return LocalProvider(
                model,
                url=get_env("VIGIL_LOCAL_LLM_URL") or DEFAULT_URL,
                api_key=get_env("VIGIL_LOCAL_LLM_API_KEY"),
                max_tokens=max_tokens,
                temperature=temperature,
            )
        except ValueError as e:
            raise LLMError(str(e)) from None
    if name == "openrouter":
        key = os.environ.get("OPENROUTER_API_KEY")
        if not key:
            raise LLMError("Falta OPENROUTER_API_KEY")
        return OpenRouterProvider(key, model, max_tokens=max_tokens, temperature=temperature)
    raise LLMError(f"Proveedor no soportado: {name} (disponibles: {', '.join(PROVIDERS)})")
