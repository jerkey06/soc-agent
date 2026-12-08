import importlib.util
from pathlib import Path

import pytest

_path = Path(__file__).parents[1] / "scripts" / "check_licenses.py"
_spec = importlib.util.spec_from_file_location("check_licenses", _path)
check_licenses = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_licenses)


@pytest.mark.parametrize(
    "text",
    [
        "GPL-2.0-only",
        "GPL-3.0-or-later",
        "AGPL-3.0",
        "GNU General Public License v2 (GPLv2)",
        "GNU Affero General Public License v3",
        "MIT OR GPL-2.0",
    ],
)
def test_copyleft_rejected(text):
    assert check_licenses.is_copyleft(text)


@pytest.mark.parametrize(
    "text",
    [
        "MIT",
        "Apache-2.0",
        "BSD-3-Clause",
        "LGPL-2.1-only",
        "LGPL-3.0-or-later",
        "GNU Lesser General Public License v2 or later (LGPLv2+)",
        "MPL-2.0",
    ],
)
def test_permissive_and_lgpl_allowed(text):
    assert not check_licenses.is_copyleft(text)
