import importlib

import soc_agent

PACKAGES = [
    "cli",
    "api",
    "app",
    "core",
    "llm",
    "tools",
    "playbooks",
    "evidence",
    "reporting",
    "domain",
    "storage",
]


def test_packages_import():
    for name in PACKAGES:
        importlib.import_module(f"soc_agent.{name}")
    assert soc_agent.__version__
