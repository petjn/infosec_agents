"""
Avaliador: compara o relatório do agente com o gabarito do dataset.

Um incidente relatado corresponde a um incidente real quando pelo menos metade
das evidências citadas pertence a ele. Assim, citar o log inteiro não pontua.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from soc.case import RULES_DIR
from soc.events import Event, load_events, parse_ts
from soc.report import Report
from soc.sigma import Alert, RuleSet

MIN_OVERLAP = 0.5
Labels = dict[str, list[dict[str, Any]]]


def load_labels(dataset: Path) -> Labels:
    return json.loads((dataset / "labels.json").read_text(encoding="utf-8"))


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 3) if whole else None


def _match(event_ids: list[str], items: list[dict[str, Any]]) -> dict[str, Any] | None:
    """O item do gabarito que concentra pelo menos metade destes eventos."""
    unique = set(event_ids)
    if not unique or not items:
        return None
    best = max(items, key=lambda item: len(unique.intersection(item["event_ids"])))
    overlap = len(unique.intersection(best["event_ids"])) / len(unique)
    return best if overlap >= MIN_OVERLAP else None


def score_alerts(alerts: list[Alert], labels: Labels) -> dict[str, Any]:
    """Qualidade das regras sozinhas, sem o agente."""
    matched = [(a, _match(a.event_ids, labels["incidents"])) for a in alerts]
    delays: dict[str, float] = {}
    for alert, incident in matched:
        if incident:
            minutes = (parse_ts(alert.first_ts) - parse_ts(incident["start"])).total_seconds() / 60
            delays[incident["id"]] = min(minutes, delays.get(incident["id"], minutes))
    detected = [i for i in labels["incidents"] if i["id"] in delays]
    true_alerts = sum(1 for _, incident in matched if incident)
    return {
        "alerts": len(alerts), "true_alerts": true_alerts,
        "false_alerts": len(alerts) - true_alerts,
        "alert_precision": _ratio(true_alerts, len(alerts)),
        "incidents": len(labels["incidents"]), "incidents_detected": len(detected),
        "incident_recall": _ratio(len(detected), len(labels["incidents"])),
        "missed": [i["title"] for i in labels["incidents"] if i["id"] not in delays],
    }


def score_report(report: Report, alerts: list[Alert], labels: Labels) -> dict[str, Any]:
    truth = {a.alert_id: _match(a.event_ids, labels["incidents"]) is not None for a in alerts}
    confusion = Counter((truth[v.alert_id], v.verdict == "true_positive") for v in report.verdicts)
    correct = confusion[True, True] + confusion[False, False]

    found: dict[str, list] = {}
    unmatched, fooled = [], []
    for incident in report.incidents:
        actual = _match(incident.evidence_event_ids, labels["incidents"])
        if actual:
            found.setdefault(actual["id"], []).append(incident)
            continue
        unmatched.append(incident.title)
        if benign := _match(incident.evidence_event_ids, labels["lookalikes"]):
            fooled.append(benign["title"])
    typed = techniques = 0
    for actual in labels["incidents"]:
        reported = found.get(actual["id"], [])
        typed += any(i.type in actual["accepted_types"] for i in reported)
        accepted = set(actual["accepted_techniques"])
        techniques += any(accepted & {t.split(".")[0] for t in i.techniques} for i in reported)

    recall = _ratio(len(found), len(labels["incidents"]))
    supported = len(report.incidents) - len(unmatched)
    precision = _ratio(supported, len(report.incidents))
    f1 = (round(2 * precision * recall / (precision + recall), 3)
          if precision and recall else (0.0 if labels["incidents"] else None))
    return {
        "triage_accuracy": _ratio(correct, len(alerts)),
        "real_alerts_dismissed": confusion[True, False],
        "false_alerts_accepted": confusion[False, True],
        "incidents_reported": len(report.incidents), "incidents_found": len(found),
        "incidents_total": len(labels["incidents"]),
        "incident_precision": precision, "incident_recall": recall, "incident_f1": f1,
        "type_correct": typed, "technique_correct": techniques,
        "missed": [i["title"] for i in labels["incidents"] if i["id"] not in found],
        "unsupported": unmatched, "benign_reported_as_incident": fooled,
        "duplicates": supported - len(found),
    }


def score_rules(rule_files: list[Path], events: list[Event], labels: Labels,
                rules_dir: Path = RULES_DIR) -> dict[str, Any]:
    """Efeito das regras propostas em um período que o agente não viu."""
    current = [p.read_text(encoding="utf-8") for p in sorted(rules_dir.glob("*.yml"))]
    proposed = [p.read_text(encoding="utf-8") for p in sorted(rule_files)]
    before = score_alerts(RuleSet.from_yaml(*current).run(events), labels)
    after = score_alerts(RuleSet.from_yaml(*current, *proposed).run(events), labels)
    return {"proposed": len(proposed), "before": before, "after": after}


def score_run(run_dir: Path, dataset: Path, holdout: Path | None) -> dict[str, Any]:
    report = Report.model_validate_json((run_dir / "report.json").read_text(encoding="utf-8"))
    events, labels = load_events(dataset / "events.jsonl"), load_labels(dataset)
    alerts = RuleSet.from_dir(RULES_DIR).run(events)
    if {a.alert_id for a in alerts} != {v.alert_id for v in report.verdicts}:
        raise ValueError("os alertas mudaram desde esta execução (dataset ou regras diferentes)")
    result = {"rules_only": score_alerts(alerts, labels),
              "agent": score_report(report, alerts, labels)}
    if holdout:
        result["proposed_rules_on_holdout"] = score_rules(
            sorted((run_dir / "proposed_rules").glob("*.yml")),
            load_events(holdout / "events.jsonl"), load_labels(holdout))
    return result


def _percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def rules_markdown(name: str, score: dict[str, Any]) -> str:
    lines = [f"## Regras sozinhas ({name})", "", "| Medida | Resultado |", "|---|---|",
             f"| Incidentes detectados | {score['incidents_detected']} de {score['incidents']} |",
             f"| Alertas verdadeiros | {score['true_alerts']} de {score['alerts']} "
             f"({_percent(score['alert_precision'])}) |", ""]
    if score["missed"]:
        lines += ["Não detectados: " + "; ".join(score["missed"]) + ".", ""]
    return "\n".join(lines)


def run_markdown(result: dict[str, Any]) -> str:
    agent = result["agent"]
    lines = ["# Placar", "", rules_markdown("mesmo log do agente", result["rules_only"]),
             "## Agente blue team", "", "| Medida | Resultado |", "|---|---|",
             f"| Triagem correta | {_percent(agent['triage_accuracy'])} |",
             f"| Alertas reais descartados | {agent['real_alerts_dismissed']} |",
             f"| Alertas falsos aceitos | {agent['false_alerts_accepted']} |",
             f"| Incidentes encontrados | {agent['incidents_found']} de {agent['incidents_total']} |",
             f"| Precisão dos incidentes | {_percent(agent['incident_precision'])} |",
             f"| F1 | {agent['incident_f1']} |",
             f"| Tipo correto | {agent['type_correct']} |",
             f"| Técnica ATT&CK aceita | {agent['technique_correct']} |", ""]
    for label, key in (("Não encontrados", "missed"), ("Sem respaldo no gabarito", "unsupported"),
                       ("Benignos tratados como incidente", "benign_reported_as_incident")):
        if agent[key]:
            lines += [f"{label}: " + "; ".join(agent[key]) + ".", ""]
    if rules := result.get("proposed_rules_on_holdout"):
        before, after = rules["before"], rules["after"]
        lines += [f"## {rules['proposed']} regras propostas, em outro período", "",
                  "| Medida | Antes | Depois |", "|---|---|---|",
                  f"| Incidentes detectados | {before['incidents_detected']} de {before['incidents']}"
                  f" | {after['incidents_detected']} de {after['incidents']} |",
                  f"| Alertas falsos | {before['false_alerts']} | {after['false_alerts']} |", ""]
    return "\n".join(lines)
