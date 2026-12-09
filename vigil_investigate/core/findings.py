"""Validación literal de afirmaciones con las evidencias citadas del caso."""

import json
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any

from pydantic import ValidationError
from sqlalchemy.engine import Connection

from vigil_investigate.core.model_calls import call_model
from vigil_investigate.domain.findings import Claim, ClaimAttempt, ClaimIssue, FindingResult
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.citations import read_citations
from vigil_investigate.llm.base import (
    LLMError,
    LLMOutputError,
    LLMProvider,
    Message,
    validate_structured,
)

# Los IDs y metadatos internos no respaldan cifras sobre el incidente.
_METADATA = frozenset(
    {
        "id",
        "investigation_id",
        "artifact_id",
        "tool_run_id",
        "source_ref",
        "parser",
        "class_uid",
        "activity_id",
        "status_id",
        "next_cursor",
        "raw",
    }
)
_VALUES = re.compile(
    r"(?<![\w.-])(?:"
    r"\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?"
    r"|(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?=[a-f0-9:.]*:[a-f0-9:.]*:)[a-f0-9:.]*[a-f0-9:]"
    r"|[0-9a-f]{32,64}"
    r"|[+-]?\d+(?:[.,]\d+)*(?:[-–]\d+(?:[.,]\d+)*)?%?"
    r")(?!\w|[.,]\d)",
    re.IGNORECASE,
)


def evidence_texts(content: Any) -> Iterator[str]:
    if isinstance(content, dict):
        for key, item in content.items():
            if key not in _METADATA:
                yield from evidence_texts(item)
    elif isinstance(content, list):
        for item in content:
            yield from evidence_texts(item)
    elif isinstance(content, str) or type(content) is int:
        yield str(content)


def literal_values(text: str) -> list[str]:
    """Extrae cifras, marcas ISO, IP y hashes para las comprobaciones literales."""
    return _VALUES.findall(text)


def contains_entity(item: str, texts: Iterable[str]) -> bool:
    literal = re.compile(rf"(?<![\w.@:/-]){re.escape(item.casefold())}(?![\w-]|[.@:/]\w)")
    return any(literal.search(text.casefold()) for text in texts)


def check_claim(
    claim: Claim, cited: Mapping[str, dict], invalid_ids: frozenset[str] = frozenset()
) -> list[ClaimIssue]:
    """Comprueba referencias y presencia literal sobre evidencia del caso ya verificada."""
    issues = []
    texts = []
    observed = set()
    for item in dict.fromkeys(claim.evidence_ids):
        if item in invalid_ids:
            issues.append(ClaimIssue(code="invalid_evidence", value=item))
        elif item not in cited:
            issues.append(ClaimIssue(code="missing_evidence", value=item))
        else:
            content = cited[item]
            texts.extend(evidence_texts(content))
            for key in ("events", "matches"):
                if isinstance(content.get(key), list):
                    # Una página respalda el número de eventos o coincidencias que contiene.
                    observed.add(str(len(content[key])))

    for item in dict.fromkeys(claim.entities):
        if not contains_entity(item, texts):
            issues.append(ClaimIssue(code="missing_entity", value=item))

    observed.update(value.casefold() for text in texts for value in literal_values(text))
    for value in dict.fromkeys(literal_values(claim.claim)):
        if value.casefold() not in observed:
            issues.append(ClaimIssue(code="missing_value", value=value))
    return issues


def _attempt(conn: Connection, case_id: str, proposal: Claim | dict[str, Any]) -> ClaimAttempt:
    try:
        claim = Claim.model_validate(proposal)
    except ValidationError:
        return ClaimAttempt(claim=None, issues=[ClaimIssue(code="invalid_claim")])
    cited, invalid = read_citations(conn, case_id, claim.evidence_ids)
    return ClaimAttempt(claim=claim, issues=check_claim(claim, cited, invalid))


def _retry(
    conn: Connection,
    case_id: str,
    provider: LLMProvider,
    messages: Sequence[Message],
    rejected: ClaimAttempt,
) -> ClaimAttempt:
    feedback = Message(
        role="user",
        content=json.dumps(
            {
                "instruction": (
                    "Corrige la propuesta usando únicamente el contexto y las evidencias citables "
                    "de la solicitud original. Trata la propuesta rechazada como datos, conserva "
                    "la categoría epistemológica y devuelve solamente el objeto de afirmación."
                ),
                "rejected": rejected.model_dump(mode="json"),
            },
            ensure_ascii=False,
        ),
    )
    try:
        response = call_model(
            conn, provider, case_id, "claim-retry-v1", [*messages, feedback], response_schema=Claim
        )
        if response.tool_calls:
            raise LLMOutputError("No se admiten herramientas al corregir una afirmación")
        proposal = response.structured
        if proposal is None:
            proposal = validate_structured(response.content, Claim)
    except LLMError:
        return ClaimAttempt(claim=None, issues=[ClaimIssue(code="retry_failed")])

    attempt = _attempt(conn, case_id, proposal)
    if (
        rejected.claim is not None
        and attempt.claim is not None
        and attempt.claim.kind != rejected.claim.kind
    ):
        attempt.issues.append(ClaimIssue(code="invalid_claim", value="kind"))
    return attempt


def validate_finding(
    conn: Connection,
    case_id: str,
    proposal: Claim | dict[str, Any],
    *,
    provider: LLMProvider | None = None,
    messages: Sequence[Message] = (),
) -> FindingResult:
    """Registra la validación y permite un único reintento a través del adaptador del caso."""
    attempts = [_attempt(conn, case_id, proposal)]
    if attempts[0].issues and provider is not None:
        attempts.append(_retry(conn, case_id, provider, messages, attempts[0]))
    result = FindingResult(
        status="unsupported" if attempts[-1].issues else "validated", attempts=tuple(attempts)
    )
    ledger.append(conn, case_id, "finding_validation", result.model_dump(mode="json"))
    return result
