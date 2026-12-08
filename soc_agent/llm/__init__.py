"""Interfaz LLMProvider y adaptadores de proveedores."""

import os

from soc_agent.llm.base import LLMError, LLMProvider
from soc_agent.llm.openrouter import OpenRouterProvider

PROVIDERS = ("openrouter",)  # el adaptador local llega en H3


def provider_from_env(model: str | None = None) -> LLMProvider:
    """SOC_LLM_PROVIDER (openrouter por defecto), SOC_LLM_MODEL y la clave del proveedor."""
    name = os.environ.get("SOC_LLM_PROVIDER", "openrouter")
    model = model or os.environ.get("SOC_LLM_MODEL")
    if not model:
        raise LLMError("Falta SOC_LLM_MODEL (p. ej. openai/gpt-4o-mini)")
    if name == "openrouter":
        key = os.environ.get("OPENROUTER_API_KEY")
        if not key:
            raise LLMError("Falta OPENROUTER_API_KEY")
        return OpenRouterProvider(key, model)
    raise LLMError(f"Proveedor no soportado: {name} (disponibles: {', '.join(PROVIDERS)})")
