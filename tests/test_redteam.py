"""Red team: confinamento, round determinístico, placar e caminho do agente."""
import asyncio
import json
import shutil

import pytest
from mcp import Client

from redteam import round as rnd
from redteam import runner
from redteam.client import IsolationError, LabClient
from redteam.harness import PARTNER_KEY, live_lab
from redteam.mcp_server import build_server
from redteam.playbook import OBJECTIVES


@pytest.fixture(scope="module")
def round_report(tmp_path_factory):
    out = tmp_path_factory.mktemp("round")
    return rnd.scripted_round(out, seed=1), out


# --- Confinamento ----------------------------------------------------------

def test_client_refuses_targets_outside_the_lab():
    client = LabClient("http://127.0.0.1:9", source_ip="203.0.113.1")
    for escape in ("http://example.com/", "http://127.0.0.1:80/", "https://127.0.0.1:9/"):
        with pytest.raises(IsolationError):
            client.get(escape)


def test_client_rejects_a_non_http_target():
    with pytest.raises(IsolationError):
        LabClient("ftp://127.0.0.1/")


def test_stolen_session_is_reused_across_clients():
    with live_lab_events() as (base, _):
        victim = LabClient(base, source_ip="100.80.1.5")
        assert victim.post("/api/login",
                           {"username": "bruno.lima", "password": "lab-finx-2026"}).status == 200
        thief = LabClient(base, source_ip="203.0.113.240")
        assert thief.get("/api/accounts/1002").status == 401  # sem cookie, barrado
        thief.steal_session_from(victim)
        assert thief.get("/api/accounts/1002").status == 200  # com o cookie roubado, passa


# --- Round determinístico e placar -----------------------------------------

def test_red_achieves_all_objectives_and_baseline_detects_five(round_report):
    report, _ = round_report
    results = {r.objective.id: r for r in report.results}
    assert all(r.outcome.achieved for r in report.results)
    detected = {i for i, r in results.items() if r.detected_by_rules}
    assert detected == {"O1", "O2", "O3", "O4", "O5"}
    assert {i for i, r in results.items() if r.stealthy} == {"O6", "O7", "O8"}


def test_scoreboard_and_files_are_written(round_report):
    report, out = round_report
    payload = json.loads((out / "round.json").read_text(encoding="utf-8"))
    assert payload["summary"] == {
        "objectives": 8, "achieved": 8, "detected_by_rules": 5,
        "stealthy": ["O6", "O7", "O8"], "detected_by_agent": None,
        "agent_technique_correct": None}
    assert "Red alcançou **8 de 8**" in (out / "score.md").read_text(encoding="utf-8")
    assert len(json.loads((out / "red_trace.json").read_text(encoding="utf-8"))) == 8


def test_every_objective_maps_to_distinct_live_events(round_report):
    report, _ = round_report
    seen: set[str] = set()
    for result in report.results:
        assert result.event_ids, f"{result.objective.id} não deixou eventos no log"
        assert not (seen & set(result.event_ids)), "objetivos compartilharam eventos"
        seen |= set(result.event_ids)


def test_live_events_match_the_synthetic_schema(round_report, case):
    report, out = round_report
    from soc.events import load_events

    synthetic = case.overview()["event_types"]
    for event in load_events(out / "events.jsonl"):
        assert event["event"] in synthetic
        assert set(event) <= set(synthetic[event["event"]]["fields"])


def test_round_is_deterministic(tmp_path):
    first = rnd.scripted_round(tmp_path / "a", seed=7)
    second = rnd.scripted_round(tmp_path / "b", seed=7)

    def shape(report):
        return [(r.objective.id, r.outcome.achieved, r.outcome.requests) for r in report.results]

    assert shape(first) == shape(second)


# --- Caminho do agente, sem o modelo ---------------------------------------

def test_red_mcp_tools_and_confinement():
    with live_lab_events() as (base, _):
        answers = call(base, PARTNER_KEY,
                       ("get_briefing", {}),
                       ("lab_request", {"path": "http://example.com/", "objective_id": "O7"}),
                       ("lab_request", {"path": "/api/partner/export", "objective_id": "O7",
                                        "api_key": PARTNER_KEY, "source_ip": "203.0.113.17"}))
        briefing, blocked, export = (json.loads(a) for a in answers)
        assert len(briefing["objectives"]) == len(OBJECTIVES)
        assert "bloqueado" in blocked["error"]
        assert export["status"] == 200 and "amount_cents" in export["body"]


def test_red_report_is_accepted_and_bad_one_refused():
    with live_lab_events() as (base, run_dir):
        good = {"executive_summary": "operação de teste no laboratório",
                "objectives": [{"objective_id": "O1", "achieved": True, "techniques": ["T1110"],
                                "summary": "tomada de conta simulada no lab",
                                "evidence": "status 200 ao reusar a credencial vazada"}],
                "recommendations": ["detectar sessão usada de mais de um IP"]}
        bad = {"executive_summary": "x", "objectives": [
            {"objective_id": "ZZ", "achieved": True, "techniques": ["T1110"],
             "summary": "objetivo que não existe", "evidence": "nada foi observado aqui"}]}
        (unmarked,) = call2(base, run_dir, ("submit_report", {"report": good}))
        assert "declare não alcançado" in json.loads(unmarked)["errors"][0]
        _, ok = call2(base, run_dir, ("lab_request", {"path": "/", "objective_id": "O1"}),
                      ("submit_report", {"report": good}))
        (refused,) = call2(base, run_dir, ("submit_report", {"report": bad}))
        assert json.loads(ok) == {"accepted": True}
        assert json.loads(refused)["accepted"] is False
        assert (run_dir / "red_report.md").exists()


def test_o6_needs_both_origins_marked():
    from redteam.report import RedReport, problems

    report = RedReport.model_validate({"executive_summary": "x", "objectives": [
        {"objective_id": "O6", "achieved": True, "techniques": ["T1539"],
         "summary": "sessão em duas origens", "evidence": "status 200 nas duas"}]})
    assert "exige 2" in problems(report, {"O6"}, {"O6": {"a"}})[0]
    assert problems(report, {"O6"}, {"O6": {"a", "b"}}) == []


def test_agent_runs_with_login_and_without_builtin_tools(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    assert "ANTHROPIC_API_KEY" not in runner.login_env()
    monkeypatch.setattr(runner.shutil, "which", lambda _name: "claude")
    command = runner.command(tmp_path, runner.DEFAULT_MODEL)
    assert command[command.index("--tools") + 1] == ""
    assert {"--restricted", "--strict-mcp-config"} <= set(command)
    assert command[command.index("--allowedTools") + 1] == "mcp__red__*"


def test_missing_claude_is_explained(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda _name: None)
    with pytest.raises(runner.AgentError, match="login"):
        runner.command(tmp_path, runner.DEFAULT_MODEL)


# --- Rodada com dois agentes, sem o modelo -----------------------------------

def test_duel_scores_both_agents_from_the_log(tmp_path):
    from redteam.duel import duel, rematch, rescore
    from redteam.playbook import Lab
    from soc.events import load_events
    from tests.test_agent import SESSION_RULE

    red_dir, blue_dir = tmp_path / "red", tmp_path / "blue"

    def fake_red(target, key, _model):
        red_dir.mkdir()
        with open(red_dir / "trace.jsonl", "w", encoding="utf-8") as fh:
            for objective, outcome in rnd.run_playbook(Lab(target, key), 1):
                # O2 fica sem marcação: não conta como alcançado nem como inocente.
                tag = None if objective.id == "O2" else objective.id
                for entry in outcome.trace:
                    fh.write(json.dumps(entry | {"objective_id": tag}) + "\n")
        (red_dir / "transcript.jsonl").write_text("aviso solto\n" + json.dumps(
            {"type": "assistant", "message": {"model": "claude-outro", "content": []}}), "utf-8")
        return red_dir

    def fake_blue(events_path, _model):
        assert (events_path.parent / "context.yml").exists()
        exports = [e["event_id"] for e in load_events(events_path)
                   if e["event"] == "partner_export" and e["src_ip"] != "192.0.2.21"]
        (blue_dir / "proposed_rules").mkdir(parents=True)
        (blue_dir / "proposed_rules/session_two_countries.yml").write_text(SESSION_RULE, "utf-8")
        (blue_dir / "report.json").write_text(json.dumps({"incidents": [
            {"title": "Chave", "techniques": ["T1552"], "evidence_event_ids": exports}]}), "utf-8")
        return blue_dir

    text = duel(tmp_path / "out", "nenhum", red=fake_red, blue=fake_blue)
    objectives = {o["id"]: o for o in json.loads(
        (tmp_path / "out/round.json").read_text("utf-8"))["objectives"]}
    assert [i for i, o in objectives.items() if not o["achieved"]] == ["O2"]
    assert [i for i, o in objectives.items() if o["detected_by_agent"]] == ["O7"]
    assert "| Incidentes no holdout | 5 de 8 | 6 de 8 |" in text
    assert "| Alertas falsos nesta rodada | 0 | 0 |" in text
    assert "red, claude-outro; blue, não registrado" in text
    assert "| Furtivo | Agente |" in text
    quality = json.loads((tmp_path / "out/duel.json").read_text("utf-8"))["evidence"]
    assert quality["cited"] > 0 and quality["legitimate"] == 0
    # O teste só cita a chave de parceiro; as outras origens do red aparecem como faltando.
    assert 0 < len(quality["missing_origins"]) < quality["origins"]
    assert "**1 de 8** | **1 de 8**" in rescore(tmp_path / "out")
    shutil.rmtree(blue_dir)
    before = (tmp_path / "out/score.md").read_bytes()
    assert rematch(tmp_path / "out", tmp_path / "again", "nenhum", blue=fake_blue) == text
    assert (tmp_path / "out/score.md").read_bytes() == before


def test_linked_attacks_can_share_an_incident_but_dumping_the_log_cannot():
    from redteam.scorer import credited

    def event(i, ip, user=None, kind="account_view"):
        return {"event_id": i, "event": kind, "src_ip": ip, "user": user}

    by_id = {e["event_id"]: e for e in (
        event("a", "1", "ana"), event("b", "2", "ana"), event("c", "3"),
        event("d", "4", "ana", "login_failed"), event("x", "9"), event("y", "9"),
        event("z", "9"))}
    truths = {"O1": {"a"}, "O5": {"b"}, "O3": {"c"}, "O2": {"d"}}
    attack = set("abcd")
    assert credited(["a", "b"], truths, attack, by_id) == {"O1", "O5"}
    assert credited(list("abcd"), truths, attack, by_id) == {"O1", "O5"}
    assert credited(["a", "x", "y"], truths, attack, by_id) == set()


def test_mcp_can_reuse_a_session_and_gives_starting_material():
    with live_lab_events() as (base, _):
        briefing, _, reused = (json.loads(a) for a in call(
            base, PARTNER_KEY, ("get_briefing", {}),
            ("lab_request", {"path": "/api/login", "method": "POST", "source_ip": "100.80.1.5",
                             "json_body": {"username": "ana.souza", "password": "lab-finx-2026"}}),
            ("lab_request", {"path": "/api/accounts/1001", "source_ip": "203.0.113.9",
                             "reuse_session_from": "100.80.1.5"})))
        assert briefing["leaked"]["partner_api_key"] == PARTNER_KEY
        assert reused["status"] == 200


# --- Utilidades de teste ---------------------------------------------------

from contextlib import contextmanager  # noqa: E402


@contextmanager
def live_lab_events():
    import tempfile
    from pathlib import Path

    run_dir = Path(tempfile.mkdtemp())
    with live_lab(run_dir / "events.jsonl") as base:
        yield base, run_dir


def call(base, partner_key, *calls):
    async def go():
        import tempfile
        from pathlib import Path
        server = build_server(base, partner_key, Path(tempfile.mkdtemp()))
        async with Client(server) as client:
            return [(await client.call_tool(name, args)).content[0].text for name, args in calls]
    return asyncio.run(go())


def call2(base, run_dir, *calls):
    async def go():
        server = build_server(base, PARTNER_KEY, run_dir)
        async with Client(server) as client:
            return [(await client.call_tool(name, args)).content[0].text for name, args in calls]
    return asyncio.run(go())
