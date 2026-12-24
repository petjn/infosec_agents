"""O caminho do agente, sem o modelo: ferramentas, relatório, placar e isolamento."""
import asyncio
import json

import pytest
from mcp import Client

from soc import runner
from soc.case import RULES_DIR
from soc.events import load_events
from soc.mcp_server import build_server
from soc.report import Report
from soc.scorer import _match, load_labels, run_markdown, score_report, score_run
from soc.sigma import RuleSet

SESSION_RULE = """
title: Evento com sessão e país
name: session_event_with_country
detection:
  selection: {session_id|exists: true, country|exists: true}
  condition: selection
---
title: Uma sessão usada em dois países
name: session_two_countries
correlation:
  type: value_count
  rules: [session_event_with_country]
  group-by: [session_id]
  timespan: 1h
  condition: {field: country, gte: 2}
level: high
"""


def perfect_report(case, labels) -> dict:
    return {
        "executive_summary": "Resumo.",
        "verdicts": [{"alert_id": a.alert_id, "reason": "conferido nos eventos",
                      "verdict": "true_positive" if _match(a.event_ids, labels["incidents"])
                      else "false_positive"} for a in case.alerts],
        "incidents": [{"title": i["title"], "type": i["accepted_types"][0], "severity": "high",
                       "techniques": [i["accepted_techniques"][0]], "summary": "s", "entities": {},
                       "evidence_event_ids": i["event_ids"][:5], "containment": []}
                      for i in labels["incidents"]],
        "proposed_rules": [{"filename": "session_two_countries.yml", "rationale": "r",
                            "yaml": SESSION_RULE}],
    }


def call(case, run_dir, *calls):
    async def go():
        async with Client(build_server(case, run_dir)) as client:
            return [(await client.call_tool(name, arguments)).content[0].text
                    for name, arguments in calls]
    return asyncio.run(go())


def test_tools_answer_and_are_audited(case, tmp_path):
    query, grouped, rule, error = call(
        case, tmp_path,
        ("query_events", {"where": {"event": "partner_export"}, "limit": 500}),
        ("aggregate", {"group_by": ["session_id"], "distinct": ["country"],
                       "where": {"session_id|exists": True}, "top": 1}),
        ("test_rule", {"yaml": SESSION_RULE}),
        ("read_source", {"path": "../datasets/dev/labels.json"}))
    assert len(json.loads(query)["events"]) == 50
    assert json.loads(grouped)["groups"][0]["distinct_country"] == 2
    assert json.loads(rule)["alerts"] == 1
    assert "não permitido" in json.loads(error)["error"]
    audit = [json.loads(x) for x in (tmp_path / "tool_calls.jsonl").read_text("utf-8").splitlines()]
    assert [a["tool"] for a in audit] == ["query_events", "aggregate", "test_rule", "read_source"]
    assert audit[0]["arguments"]["where"] == {"event": "partner_export"} and audit[3]["error"]


def test_report_is_accepted_and_scored(case, datasets, tmp_path):
    report = perfect_report(case, load_labels(datasets["dev"]))
    (answer,) = call(case, tmp_path, ("submit_report", {"report": report}))
    assert json.loads(answer) == {"accepted": True}
    result = score_run(tmp_path, datasets["dev"], datasets["holdout"])
    agent = result["agent"]
    assert agent["triage_accuracy"] == agent["incident_f1"] == 1.0
    assert agent["type_correct"] == agent["technique_correct"] == 8
    rules = result["proposed_rules_on_holdout"]
    assert rules["after"]["incidents_detected"] == rules["before"]["incidents_detected"] + 1
    assert rules["after"]["false_alerts"] == rules["before"]["false_alerts"]
    assert "8 de 8" in run_markdown(result)


def test_bad_report_is_refused(case, dev, tmp_path):
    report = perfect_report(case, load_labels(dev))
    report["verdicts"].pop()
    report["incidents"][0]["evidence_event_ids"] = ["ev-inventado"]
    report["proposed_rules"][0]["yaml"] = "title: quebrada"
    (answer,) = call(case, tmp_path, ("submit_report", {"report": report}))
    answer = json.loads(answer)
    assert not answer["accepted"] and len(answer["errors"]) == 3
    assert not (tmp_path / "report.json").exists()


def test_scorer_penalizes_wrong_conclusions(case, dev):
    labels = load_labels(dev)
    data = perfect_report(case, labels)
    # Um benigno vira incidente e outro "incidente" cita eventos de toda parte.
    data["incidents"][0]["evidence_event_ids"] = labels["lookalikes"][0]["event_ids"][:5]
    data["incidents"][1]["evidence_event_ids"] = [e["event_id"] for e in case.events[::80]]
    for verdict in data["verdicts"]:
        verdict["verdict"] = "false_positive"
    score = score_report(Report.model_validate(data), case.alerts, labels)
    assert score["incidents_found"] == 6 and score["incident_precision"] == 0.75
    assert score["benign_reported_as_incident"] == [labels["lookalikes"][0]["title"]]
    assert score["real_alerts_dismissed"] == 8


def test_scorer_uses_the_same_alert_numbers(case, dev):
    rerun = RuleSet.from_dir(RULES_DIR).run(load_events(dev / "events.jsonl"))
    assert [a.as_dict() for a in rerun] == [a.as_dict() for a in case.alerts]


def test_agent_runs_with_login_and_without_builtin_tools(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    assert "ANTHROPIC_API_KEY" not in runner.login_env()
    monkeypatch.setattr(runner.shutil, "which", lambda _name: "claude")
    command = runner.command(tmp_path, runner.DEFAULT_MODEL)
    assert command[command.index("--tools") + 1] == ""
    assert {"--restricted", "--strict-mcp-config"} <= set(command)


def test_missing_claude_is_explained(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda _name: None)
    with pytest.raises(runner.AgentError, match="login"):
        runner.command(tmp_path, runner.DEFAULT_MODEL)
