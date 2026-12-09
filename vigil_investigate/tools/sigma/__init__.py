"""Evaluador de reglas Sigma sobre los eventos normalizados (H3-11).

Un subconjunto de la especificación, el que usa el conjunto curado de rules/:
- selecciones como mapa (AND de campos) o lista de mapas (OR);
- valores con comodines * y ?, y listas de valores (OR);
- modificadores contains, startswith, endswith, all, windash y re;
- condiciones con and, or, not, paréntesis, "1 of x*", "all of x*" y "them".

Una regla con algo fuera de ese subconjunto (otro modificador, búsqueda por palabras clave,
agregaciones, un campo sin correspondencia en el esquema) no se carga: es mejor rechazarla que
evaluarla mal. Las cadenas se comparan sin distinguir mayúsculas, como manda Sigma.

Las reglas de SigmaHQ están bajo la Detection Rule License 1.1: cada coincidencia conserva
el autor y el enlace a la regla (rules/LICENSE-DRL-1.1.md).
"""

import fnmatch
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from vigil_investigate.domain.events import Event, OcsfClass

RULES_DIR = Path(__file__).parent / "rules"
UPSTREAM_COMMIT = "06c6890432a01ba6112b448642308ac0e52696d9"
LICENSE = "DRL-1.1"
LICENSE_URL = "https://github.com/SigmaHQ/Detection-Rule-License"

# logsource.category → clase OCSF, carpeta en SigmaHQ y campos Sigma → campo del evento.
# Un campo que empieza por "." se lee de Event; el resto, de Event.attributes.
CATEGORIES: dict[str, tuple[OcsfClass, str, dict[str, str]]] = {
    "process_creation": (
        OcsfClass.PROCESS_ACTIVITY,
        "rules/windows/process_creation",
        {
            "Image": ".process",
            "User": ".user",
            "CommandLine": "command_line",
            "OriginalFileName": "original_file_name",
            "ParentImage": "parent_image",
            "ParentCommandLine": "parent_command_line",
            "CurrentDirectory": "current_directory",
            "IntegrityLevel": "integrity_level",
            "ParentUser": "parent_user",
        },
    ),
    "ps_script": (
        OcsfClass.SCRIPT_ACTIVITY,
        "rules/windows/powershell/powershell_script",
        {"ScriptBlockText": "script_block_text", "Path": "path"},
    ),
}
_MODIFIERS = {"contains", "startswith", "endswith", "all", "windash", "re"}
_DASHES = ("-", "/", "–", "—", "―")  # windash: - / – — ―

Matcher = Callable[[Event], bool]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    author: str
    level: str
    status: str
    category: str
    class_uid: int
    tags: tuple[str, ...]
    url: str
    file: str
    matches: Matcher

    def attribution(self) -> dict[str, str]:
        """Lo que la DRL 1.1 pide conservar en cada coincidencia."""
        return {"author": self.author, "rule_url": self.url, "license": LICENSE}


def _getter(category: str, field: str) -> Callable[[Event], Any]:
    target = CATEGORIES[category][2].get(field)
    if target is None:
        raise ValueError(f"campo sin correspondencia en el esquema: {field}")
    if target.startswith("."):
        name = target[1:]
        return lambda e: getattr(e, name)
    return lambda e: e.attributes.get(target)


def _glob(value: str) -> re.Pattern:
    # Sigma: * y ? son comodines; \\* \\? \\\\ son literales; otra barra es literal.
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


def _windash(value: str) -> list[str]:
    starts = [i for i, ch in enumerate(value) if ch == "-" and (i == 0 or value[i - 1].isspace())]
    variants = []
    for dash in _DASHES:
        chars = list(value)
        for i in starts:
            chars[i] = dash
        variants.append("".join(chars))
    return list(dict.fromkeys(variants))


def _field(category: str, key: str, values: Any) -> Matcher:
    name, *mods = key.split("|")
    if unknown := set(mods) - _MODIFIERS:
        raise ValueError(f"modificador no soportado: {', '.join(sorted(unknown))}")
    get = _getter(category, name)
    values = values if isinstance(values, list) else [values]
    if any(v is not None and not isinstance(v, str | int) for v in values):
        raise ValueError(f"valor no soportado en {key}")
    if None in values:
        if len(values) > 1 or mods:
            raise ValueError(f"null combinado con otros valores en {key}")
        return lambda e: get(e) in (None, "")
    texts = [str(v) for v in values]
    if "windash" in mods:
        texts = [w for t in texts for w in _windash(t)]
    if "re" in mods:
        if set(mods) - {"re"}:
            raise ValueError(f"re no admite otros modificadores en {key}")
        patterns = [re.compile(t) for t in texts]
    else:
        pre = "*" if "contains" in mods or "endswith" in mods else ""
        post = "*" if "contains" in mods or "startswith" in mods else ""
        patterns = [_glob(pre + t + post) for t in texts]

    def check(pattern: re.Pattern, value: Any) -> bool:
        if value is None:
            return False
        text = str(value)
        return bool(pattern.search(text) if "re" in mods else pattern.fullmatch(text))

    combine = all if "all" in mods else any
    return lambda e: combine(check(p, get(e)) for p in patterns)


def _selection(category: str, body: Any) -> Matcher:
    if isinstance(body, dict):
        if not body:
            raise ValueError("selección vacía")
        fields = [_field(category, str(k), v) for k, v in body.items()]
        return lambda e: all(f(e) for f in fields)
    if isinstance(body, list) and body and all(isinstance(m, dict) for m in body):
        options = [_selection(category, m) for m in body]
        return lambda e: any(o(e) for o in options)
    raise ValueError("búsqueda por palabras clave no soportada")


_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _condition(text: str, selections: dict[str, Matcher]) -> Matcher:
    if "|" in text:
        raise ValueError("agregaciones no soportadas")
    tokens = []
    pos = 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if m is None:
            if text[pos:].strip():
                raise ValueError(f"condición no soportada: {text}")
            break
        tokens.append(m.group(1))
        pos = m.end()

    def peek() -> str | None:
        return tokens[0].lower() if tokens else None

    def take() -> str:
        if not tokens:
            raise ValueError(f"condición incompleta: {text}")
        return tokens.pop(0)

    def names(pattern: str) -> list[Matcher]:
        found = [
            m for n, m in selections.items() if pattern == "them" or fnmatch.fnmatchcase(n, pattern)
        ]
        if not found:
            raise ValueError(f"ninguna selección coincide con {pattern}")
        return found

    def factor() -> Matcher:
        tok = take()
        low = tok.lower()
        if low == "not":
            inner = factor()
            return lambda e: not inner(e)
        if tok == "(":
            inner = expr()
            if take() != ")":
                raise ValueError(f"paréntesis sin cerrar: {text}")
            return inner
        if low in ("1", "all", "any") and peek() == "of":
            take()
            group = names(take())
            if low == "all":
                return lambda e: all(m(e) for m in group)
            return lambda e: any(m(e) for m in group)
        if tok not in selections:
            raise ValueError(f"selección desconocida: {tok}")
        return selections[tok]

    def term() -> Matcher:
        parts = [factor()]
        while peek() == "and":
            take()
            parts.append(factor())
        return parts[0] if len(parts) == 1 else lambda e: all(p(e) for p in parts)

    def expr() -> Matcher:
        parts = [term()]
        while peek() == "or":
            take()
            parts.append(term())
        return parts[0] if len(parts) == 1 else lambda e: any(p(e) for p in parts)

    result = expr()
    if tokens:
        raise ValueError(f"condición no soportada: {text}")
    return result


def parse_rule(text: str, file: str = "regla.yml") -> Rule:
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict):
        raise ValueError(f"{file}: no es una regla Sigma")  # noqa: TRY004  # quien carga captura ValueError
    try:
        source = doc.get("logsource") or {}
        category = source.get("category")
        if source.get("product") != "windows" or category not in CATEGORIES:
            raise ValueError(f"logsource no soportado: {source}")
        detection = dict(doc["detection"])
        condition = detection.pop("condition")
        selections = {str(k): _selection(category, v) for k, v in detection.items()}
        conditions = [
            _condition(c, selections)
            for c in (condition if isinstance(condition, list) else [condition])
        ]
        class_uid, folder, _ = CATEGORIES[category]
        return Rule(
            id=str(doc["id"]),
            title=str(doc["title"]),
            author=str(doc.get("author") or "desconocido"),
            level=str(doc.get("level") or "unknown"),
            status=str(doc.get("status") or "unknown"),
            category=category,
            class_uid=class_uid,
            tags=tuple(str(t) for t in doc.get("tags") or ()),
            url=f"https://github.com/SigmaHQ/sigma/blob/{UPSTREAM_COMMIT}/{folder}/{file}",
            file=file,
            matches=lambda e: e.class_uid == class_uid and any(c(e) for c in conditions),
        )
    except (KeyError, TypeError, re.error, ValueError) as e:
        raise ValueError(f"{file}: {e}") from None


def load_rules(directory: Path = RULES_DIR) -> list[Rule]:
    """Las reglas del directorio, ordenadas por archivo. Una regla inválida es un error."""
    rules = [
        parse_rule(path.read_text(encoding="utf-8"), path.name)
        for path in sorted(directory.glob("*.yml"))
    ]
    if len({r.id for r in rules}) != len(rules):
        raise ValueError("hay reglas Sigma con el mismo id")
    return rules
