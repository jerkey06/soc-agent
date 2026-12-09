import importlib

import vigil_investigate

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
        importlib.import_module(f"vigil_investigate.{name}")
    assert vigil_investigate.__version__
