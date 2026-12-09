"""Pruebas de detección sobre logs de autenticación sintéticos."""

import pytest
import sqlalchemy as sa

from vigil_investigate.app.cases import add_artifact, execute_playbook
from vigil_investigate.core.ingest import ingest
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.playbooks import builtin_definition
from vigil_investigate.playbooks.schema import StepRef, load_playbook
from vigil_investigate.storage.tables import evidence

CASE = "INC-TEST-1"
FACTS = {
    "alert_category": "authentication_failure",
    "source_ip": "203.0.113.7",
    "target_account": "ana",
    "target_host": "srv",
    "window": {"start": "2026-12-08T12:00:00Z", "end": "2026-12-08T12:01:00Z"},
}


def test_builtin_definition_uses_only_prior_step_outputs():
    definition = builtin_definition("brute-force")
    playbook = load_playbook(definition)
    assert (playbook.id, playbook.version) == ("brute-force", 2)
    followup = next(step for step in playbook.steps if step.id == "success_after")
    assert followup.args["after_time"] == StepRef(from_step="failures.last_time_utc")
    with pytest.raises(ValueError, match="referenciar un paso anterior"):
        load_playbook(definition.replace("from_step: failures.", "from_step: success_after."))


def _line(second, status, *, user="ana", host="srv", ip="203.0.113.7"):
    return f"2026-12-08T12:{second // 60:02}:{second % 60:02}Z {host} sshd[77]: {status} password for {user} from {ip} port 2222 ssh2"


@pytest.mark.parametrize(("failure_count", "later_success"), [(4, True), (5, False), (5, True)])
def test_brute_force_uses_correlated_ordered_evidence(conn, tmp_path, failure_count, later_success):
    store = ArtifactStore(tmp_path / "store")
    path = tmp_path / "auth.log"
    rows = [
        _line(0, "Accepted"),
        *(_line(second, "Failed") for second in range(1, failure_count + 1)),
        _line(failure_count, "Accepted"),
        _line(6, "Failed", user="bea"),
        _line(7, "Accepted", host="otro"),
        _line(8, "Accepted", ip="203.0.113.8"),
        _line(9, "Accepted", user="bea"),
        _line(60, "Accepted"),
    ]
    if later_success:
        rows.append(_line(10, "Accepted"))
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    original = add_artifact(conn, store, CASE, path)
    ingest(conn, store, CASE, original.id, "linux_auth")

    result = execute_playbook(conn, store, CASE, builtin_definition("brute-force"), FACTS)
    assert result.state == "RECOLECTANDO" and result.missing_data == []
    expected = ["success_after.count > 0"] if failure_count >= 5 and later_success else []
    assert result.escalation_reasons == expected

    chain = ledger.entries(conn, CASE)
    assert ledger.verify_chain(chain) == []
    steps = {
        entry.content["step_id"]: entry.content
        for entry in chain
        if entry.entry_type == "playbook_step"
    }

    def events_for(name):
        evidence_id = steps[name]["evidence_ids"][0]
        query = sa.select(evidence.c.content).where(evidence.c.id == evidence_id)
        return conn.execute(query).scalar_one()["events"]

    failures = events_for("failures")
    assert len(failures) == failure_count
    assert all(e["status_id"] == 2 and e["artifact_id"] == original.id for e in failures)
    assert failures[0]["source_ref"] == "line:2"
    if failure_count < 5:
        assert steps["success_after"]["status"] == "skipped"
    elif later_success:
        (success,) = events_for("success_after")
        assert success["source_ref"] == f"line:{len(rows)}" and success["status_id"] == 1
    else:
        assert events_for("success_after") == []


@pytest.mark.parametrize("has_coverage", [False, True])
def test_empty_result_is_distinct_from_missing_auth_telemetry(conn, tmp_path, has_coverage):
    store = ArtifactStore(tmp_path / "store")
    path = tmp_path / "auth.log"
    rows = [_line(60, "Accepted"), _line(3, "Accepted", host="otro")]
    if has_coverage:
        rows.append(_line(4, "Accepted", user="bea", ip="203.0.113.8"))
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    original = add_artifact(conn, store, CASE, path)
    ingest(conn, store, CASE, original.id, "linux_auth")

    result = execute_playbook(conn, store, CASE, builtin_definition("brute-force"), FACTS)
    chain = ledger.entries(conn, CASE)
    steps = {
        entry.content["step_id"]: entry.content
        for entry in chain
        if entry.entry_type == "playbook_step"
    }
    gaps = [entry.content for entry in chain if entry.entry_type == "telemetry_gap"]
    assert ledger.verify_chain(chain) == []
    if has_coverage:
        assert result.state == "RECOLECTANDO"
        assert steps["failures"]["status"] == "no_results"
        assert result.telemetry_gaps == [] and gaps == [] and result.confidence_cap is None
    else:
        assert result.state == "ESPERANDO_ANALISTA" and result.confidence_cap == "low"
        assert set(steps) == {"auth_coverage"}
        (gap,) = result.telemetry_gaps
        (audit,) = gaps
        assert gap.kind == "missing_records" and gap.step_id == "auth_coverage"
        assert audit["confidence_cap"] == "low" and audit["evidence_ids"] == gap.evidence_ids
        assert audit["tool_run_id"] == gap.tool_run_id
