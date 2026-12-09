"""Interfaz LLMProvider y adaptadores de proveedores."""

import os

from soc_agent.llm.base import LLMError, LLMProvider
from soc_agent.llm.local import DEFAULT_URL, LocalProvider
from soc_agent.llm.openrouter import OpenRouterProvider

PROVIDERS = ("openrouter", "local")


def provider_from_env(
    model: str | None = None,
    *,
    max_tokens: int | None = None,
    temperature: float | None = None,
) -> LLMProvider:
    """SOC_LLM_PROVIDER (openrouter por defecto), SOC_LLM_MODEL y la clave del proveedor.

    Con "local": SOC_LOCAL_LLM_URL (Ollama en loopback por defecto) y, si el servidor la
    pide, SOC_LOCAL_LLM_API_KEY."""
    name = os.environ.get("SOC_LLM_PROVIDER", "openrouter")
    model = model or os.environ.get("SOC_LLM_MODEL")
    if not model:
        raise LLMError("Falta SOC_LLM_MODEL (p. ej. openai/gpt-4o-mini o llama3.1:8b)")
    if name == "local":
        try:
            return LocalProvider(
                model,
                url=os.environ.get("SOC_LOCAL_LLM_URL") or DEFAULT_URL,
                api_key=os.environ.get("SOC_LOCAL_LLM_API_KEY"),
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
