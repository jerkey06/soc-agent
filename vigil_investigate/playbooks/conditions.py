"""Comparaciones de escalares sobre rutas de datos."""

import json
import operator
import re
from dataclasses import dataclass
from typing import Any

_EXPRESSION = re.compile(r"([a-zA-Z_][\w-]*(?:\.[a-zA-Z_][\w-]*)*)\s*(==|!=|>=|<=|>|<)\s*(.+)")
_COMPARE = {
    "==": operator.eq,
    "!=": operator.ne,
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
}
MISSING = object()


def lookup(data: dict, path: str) -> Any:
    value = data
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            return MISSING
        value = value[key]
    return value


@dataclass(frozen=True)
class Condition:
    expression: str
    path: str
    comparison: str
    expected: str | int | bool | None

    def matches(self, data: dict) -> bool:
        actual = lookup(data, self.path)
        if type(actual) is not type(self.expected):
            return False
        return _COMPARE[self.comparison](actual, self.expected)


def parse_condition(text: object) -> Condition:
    match = (
        _EXPRESSION.fullmatch(text.strip()) if isinstance(text, str) and len(text) <= 512 else None
    )
    if match is None:
        raise ValueError("Se esperaba una comparación entre una ruta y un escalar JSON")
    path, comparison, literal = match.groups()
    expected = json.loads(literal)
    if type(expected) not in (str, int, bool, type(None)):
        raise ValueError("La condición debe comparar un entero, texto, booleano o null")
    if comparison not in ("==", "!=") and type(expected) not in (int, str):
        raise ValueError("Las comparaciones de orden requieren un entero o texto")
    return Condition(text.strip(), path, comparison, expected)
