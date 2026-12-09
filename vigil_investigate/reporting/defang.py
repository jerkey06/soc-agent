"""Desactiva indicadores en la presentación conservando el texto y sus fragmentos."""

import re
from collections.abc import Iterable, Iterator
from ipaddress import IPv6Address

_DOT = r"(?:\.|\[\.\])"
_LABEL = r"[^\W_](?:[^\W_]|-){0,62}"
_TLD = r"(?:xn--[a-z0-9-]+|[^\W\d_]{2,63})"
_DOMAIN = rf"(?:{_LABEL}{_DOT})+{_TLD}"
_IPV4 = rf"(?:[0-9]{{1,3}}{_DOT}){{3}}[0-9]{{1,3}}"

_SCHEME = re.compile(r"\b(?:(?P<http>https?)(?=://)|(?:ftp:(?=//)|mailto:))", re.IGNORECASE)
_HOST = re.compile(
    rf"(?<![\w.])(?<!\[\.\])(?:{_IPV4}|{_DOMAIN})(?![\w-]|{_DOT}\w|[\w.+%-]*(?:@|\[@\]))",
    re.IGNORECASE,
)
_EMAIL_AT = re.compile(rf"(?<=[\w.+%-])@(?=(?:{_DOMAIN}|{_IPV4})(?![\w-]|{_DOT}\w))", re.IGNORECASE)
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9a-f.]{0,15}:){2,8}[0-9a-f.]{0,15}(?![\w:])", re.IGNORECASE)
_DELIMITER = re.compile(r"\[[.:]\]|[.:]")


def _edits(text: str) -> dict[int, str]:
    edits = {}
    for match in _SCHEME.finditer(text):
        if match["http"]:
            # Conserva mayúsculas y minúsculas, también cuando el esquema cruza estilos.
            for index in (match.start() + 1, match.start() + 2):
                edits[index] = "X" if text[index].isupper() else "x"
        else:
            index = match.end() - 1
            edits[index] = "[:]"
    for match in _EMAIL_AT.finditer(text):
        edits[match.start()] = "[@]"
    for match in _HOST.finditer(text):
        for delimiter in _DELIMITER.finditer(match[0]):
            if len(delimiter[0]) == 1:
                edits[match.start() + delimiter.start()] = "[.]"
    for match in _IPV6.finditer(text):
        candidate = match[0].rstrip(".")
        try:
            IPv6Address(candidate)
        except ValueError:
            continue  # Por ejemplo, una hora 12:00:00.
        for delimiter in _DELIMITER.finditer(candidate):
            if len(delimiter[0]) == 1:
                edits[match.start() + delimiter.start()] = f"[{delimiter[0]}]"
    return edits


def defang_fragments(fragments: Iterable[str]) -> Iterator[str]:
    """Desactiva IOCs incluso si un indicador abarca varios fragmentos de texto."""
    fragments = tuple(fragments)
    edits = iter(sorted(_edits("".join(fragments)).items()))
    edit = next(edits, None)
    offset = 0
    for fragment in fragments:
        start = 0
        end = offset + len(fragment)
        pieces = []
        while edit is not None and edit[0] < end:
            local_index = edit[0] - offset
            pieces.extend((fragment[start:local_index], edit[1]))
            start = local_index + 1
            edit = next(edits, None)
        pieces.append(fragment[start:])
        yield "".join(pieces)
        offset = end


def defang(text: str) -> str:
    return next(defang_fragments((text,)))
