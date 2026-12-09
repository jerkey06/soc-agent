"""Lectura acotada de registros JSON, JSON por línea y CSV."""

import csv
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import chain
from typing import Any, BinaryIO

from vigil_investigate.domain.events import tz_limitation

MAX_RECORD = 256 * 1024
MAX_DOCUMENT = 16 * 1024 * 1024


@dataclass
class Stats:
    records: int = 0
    unrecognized: int = 0
    assumed_tz: int = 0
    formats: set[str] = field(default_factory=set)
    notes: set[str] = field(default_factory=set)

    def limitations(self, artifact_id: str) -> list[str]:
        out = [f"{artifact_id}: {note}" for note in sorted(self.notes)]
        if self.unrecognized:
            out.append(
                f"{self.unrecognized} de {self.records} registros de {artifact_id} no se analizaron"
            )
        if self.assumed_tz:
            out.append(tz_limitation(artifact_id, self.assumed_tz))
        return out


@dataclass(frozen=True)
class Record:
    ref: str
    raw: str = ""
    data: dict[str, Any] | None = None


def lines(stream: BinaryIO) -> Iterator[tuple[int, str | None]]:
    number = 0
    while chunk := stream.readline(MAX_RECORD + 1):
        number += 1
        if len(chunk) > MAX_RECORD:
            while chunk and not chunk.endswith(b"\n"):
                chunk = stream.readline(MAX_RECORD + 1)
            yield number, None
        else:
            yield number, chunk.decode("utf-8-sig" if number == 1 else "utf-8", "replace")


def _bad_constant(value: str) -> None:
    raise ValueError(f"Constante JSON inválida: {value}")


def _json(payload: str) -> Any:
    return json.loads(payload, parse_constant=_bad_constant)


def _as_records(value: Any, prefix: str | None = None) -> Iterator[Record]:
    if isinstance(value, dict) and isinstance(value.get("hits"), dict):
        hits = value["hits"].get("hits")
        if isinstance(hits, list):
            value = hits
            kind = "hit"
        else:
            kind = "record"
    else:
        kind = "record"
    entries = value if isinstance(value, list) else [value]
    for number, item in enumerate(entries, 1):
        ref = f"{kind}:{number}"
        if prefix is not None:
            ref = f"{prefix}:{ref}"
        data = item if isinstance(item, dict) else None
        try:
            raw = json.dumps(item, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        except (ValueError, RecursionError):
            yield Record(ref)
            continue
        yield Record(ref, raw, data)


def json_records(stream: BinaryIO, stats: Stats) -> Iterator[Record]:
    rows = lines(stream)
    first = next(((n, s) for n, s in rows if s is None or s.strip()), None)
    if first is None:
        return
    _, lead = first
    prefix = lead.lstrip() if lead is not None else ""
    if lead is None:
        stream.seek(0)
        prefix = stream.read(MAX_RECORD + 1).decode("utf-8-sig", "replace").lstrip()
    document = lead is None and prefix.startswith(("{", "["))
    if lead is not None and prefix.startswith(("{", "[")):
        if prefix.startswith("["):
            document = True
        else:
            try:
                _json(lead)
            except (ValueError, RecursionError):
                document = True
    if document:
        stream.seek(0)
        block = stream.read(MAX_DOCUMENT + 1)
        if len(block) <= MAX_DOCUMENT:
            try:
                value = _json(block.decode("utf-8-sig"))
            except (ValueError, RecursionError):
                if prefix.startswith("["):
                    stats.formats.add("json")
                    yield Record("record:1")
                    return
            else:
                stats.formats.add("json")
                yield from _as_records(value)
                return
        elif prefix.startswith("[") or prefix.strip() == "{":
            stats.notes.add("Documento JSON mayor de 16 MiB")
            stats.formats.add("json")
            yield Record("record:1")
            return
        stream.seek(0)
        rows = lines(stream)
    elif lead is None:
        stream.seek(0)
        rows = lines(stream)
    else:
        rows = chain((first,), rows)

    stats.formats.add("jsonl")
    for number, line in rows:
        ref = f"line:{number}"
        if line is None:
            stats.notes.add("Hay líneas mayores de 256 KiB")
            yield Record(ref)
            continue
        if not line.strip():
            continue
        try:
            data = _json(line)
        except (ValueError, RecursionError):
            yield Record(ref)
            continue
        if isinstance(data, dict) and isinstance(data.get("hits"), dict):
            yield from _as_records(data, ref)
        else:
            yield Record(ref, line.rstrip("\r\n"), data if isinstance(data, dict) else None)


class _CsvLines:
    def __init__(self, stream: BinaryIO) -> None:
        self.lines = lines(stream)
        self.number = 0
        self.chunks: list[str] = []
        self.size = 0

    def __iter__(self) -> "_CsvLines":
        return self

    def __next__(self) -> str:
        self.number, text = next(self.lines)
        if text is None:
            raise csv.Error("Línea demasiado larga")
        self.size += len(text.encode("utf-8"))
        if self.size > MAX_RECORD:
            raise csv.Error("Registro demasiado largo")
        self.chunks.append(text)
        return text


def csv_records(stream: BinaryIO, stats: Stats) -> Iterator[Record]:
    stats.formats.add("csv")
    source = _CsvLines(stream)
    reader = csv.reader(source, strict=True)
    head = None
    while True:
        source.chunks.clear()
        source.size = 0
        ref = f"line:{source.number + 1}"
        try:
            row = next(reader)
        except StopIteration:
            return
        except csv.Error:
            stats.notes.add("CSV ilegible o demasiado grande; no se continuó tras el registro")
            yield Record(ref)
            return

        if not row:
            continue
        if head is None:
            head = [column.strip().casefold() for column in row]
            if "" in head or len(set(head)) != len(head):
                stats.notes.add("Cabecera CSV con columnas vacías o duplicadas")
                yield Record(ref)
                return
            continue
        raw = "".join(source.chunks).rstrip("\r\n")
        if len(row) != len(head):
            yield Record(ref, raw)
            continue
        yield Record(ref, raw, dict(zip(head, row, strict=True)))
