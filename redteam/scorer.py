"""
Placar do round red × blue.

O árbitro tem o 'gabarito' que o blue team não tem: para cada objetivo do red,
ele sabe quais eventos do log central aquele ataque produziu, reconstruídos pela
origem (src_ip) e pela janela de tempo da execução. Com isso mede:

    alcançado   o objetivo atingiu seu alvo funcional (tomar conta, exfiltrar…);
    detectado   uma regra da linha de base (ou o agente blue) cobriu o ataque;
    furtivo     alcançado e não detectado pela linha de base.

Um alerta cobre um objetivo quando pelo menos metade dos eventos do alerta
pertence àquele objetivo.

Um incidente do agente blue pode juntar vários ataques, desde que:
    - ao menos metade das evidências seja de ataque, e não de tráfego legítimo;
    - os ataques creditados estejam ligados entre si por IP, sessão ou usuário.
Sem a segunda condição, um único incidente com o log inteiro teria nota máxima.
O critério original, de um ataque por incidente, segue em `agent_detected_v1`.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from redteam.playbook import Objective, Outcome
from soc.events import Event, parse_ts
from soc.sigma import Alert

MIN_OVERLAP = 0.5
MARGIN = timedelta(seconds=120)  # folga para o atraso entre a requisição e o log


def ground_truth(outcome: Outcome, events: list[Event]) -> list[str]:
    """Os event_id que este objetivo deixou no log: mesma origem, na janela."""
    if outcome.event_ids is not None:
        return outcome.event_ids
    low, high = outcome.window
    if low is None:
        return []
    start, end = parse_ts(low) - MARGIN, parse_ts(high) + MARGIN
    sources = set(outcome.sources)
    return [e["event_id"] for e in events
            if e.get("src_ip") in sources and start <= parse_ts(e["ts"]) <= end]


def _covers(alert_ids: list[str], truth: set[str]) -> bool:
    if not alert_ids:
        return False
    return len(set(alert_ids) & truth) / len(alert_ids) >= MIN_OVERLAP


@dataclass
class ObjectiveResult:
    objective: Objective
    outcome: Outcome
    event_ids: list[str]
    rules_fired: list[str]           # títulos das regras que cobriram o ataque
    agent_detected: bool = False
    agent_technique_ok: bool = False
    agent_detected_v1: bool = False

    @property
    def detected_by_rules(self) -> bool:
        return bool(self.rules_fired)

    @property
    def stealthy(self) -> bool:
        return self.outcome.achieved and not self.detected_by_rules


def _links(events: list[Event]) -> set[tuple[str, str]]:
    """IPs, sessões e usuários de um ataque. Um login recusado não liga o
    usuário: quem testa senhas em massa não tem relação com cada cliente."""
    return {(field, event[field]) for event in events
            for field in ("src_ip", "session_id", "user")
            if event.get(field) and not (field == "user" and event["event"] == "login_failed")}


def credited(evidence: list[str], truths: dict[str, set[str]], attack: set[str],
             by_id: dict[str, Event]) -> set[str]:
    """Objetivos que um incidente do blue comprova, pelas evidências citadas."""
    if not _covers(evidence, attack):
        return set()
    cited = {i: set(evidence) & truth for i, truth in truths.items() if set(evidence) & truth}
    links = {i: _links([by_id[e] for e in truths[i]]) for i in cited}
    groups: list[set[str]] = []
    for objective in cited:
        joined = [g for g in groups if any(links[objective] & links[o] for o in g)]
        groups = [g for g in groups if g not in joined] + [{objective}.union(*joined)]
    # Ataques sem ligação no mesmo incidente: só o grupo mais bem comprovado vale.
    return max(groups, key=lambda g: sum(len(cited[o]) for o in g), default=set())


def score_round(objectives: list[tuple[Objective, Outcome]], events: list[Event],
                alerts: list[Alert], agent_incidents: list[dict[str, Any]] | None = None,
                attack: set[str] | None = None) -> list[ObjectiveResult]:
    results = []
    by_id = {e["event_id"]: e for e in events}
    truths = {o.id: set(ground_truth(outcome, events)) for o, outcome in objectives}
    attack = (attack or set()).union(*truths.values())
    proven = [(incident, credited(incident["evidence_event_ids"], truths, attack, by_id))
              for incident in agent_incidents or []]
    for objective, outcome in objectives:
        truth = truths[objective.id]
        fired = sorted({a.rule_title for a in alerts if _covers(a.event_ids, truth)})
        result = ObjectiveResult(objective, outcome, sorted(truth), fired)
        for incident, objective_ids in proven:
            result.agent_detected_v1 |= _covers(incident["evidence_event_ids"], truth)
            if objective.id in objective_ids:
                result.agent_detected = True
                techniques = {t.split(".")[0] for t in incident.get("techniques", [])}
                principal = {t.split(".")[0] for t in objective.techniques}
                result.agent_technique_ok |= bool(techniques & principal)
        results.append(result)
    return results


def evidence_quality(incidents: list[dict[str, Any]], events: list[Event],
                     attack: set[str]) -> dict[str, Any]:
    """Informativo, fora da nota: o que o blue citou a mais e deixou de citar."""
    cited = [i for incident in incidents for i in incident["evidence_event_ids"]]
    by_id = {e["event_id"]: e for e in events}
    origins = {by_id[i]["src_ip"] for i in attack}
    return {"cited": len(cited), "legitimate": sum(i not in attack for i in cited),
            "origins": len(origins),
            "missing_origins": sorted(origins - {by_id[i]["src_ip"] for i in cited})}


def quality_markdown(quality: dict[str, Any]) -> str:
    missing = ", ".join(quality["missing_origins"]) or "nenhuma"
    return (f"Evidências citadas pelo blue: {quality['cited']}, das quais {quality['legitimate']} "
            f"de tráfego legítimo. Origens do red sem nenhuma evidência citada: {missing} "
            f"(de {quality['origins']}). Estes números não entram na nota.")


def summary(results: list[ObjectiveResult], with_agent: bool = False) -> dict[str, Any]:
    achieved = [r for r in results if r.outcome.achieved]
    return {
        "objectives": len(results),
        "achieved": len(achieved),
        "detected_by_rules": sum(r.detected_by_rules for r in results),
        "stealthy": [r.objective.id for r in results if r.stealthy],
        "detected_by_agent": sum(r.agent_detected for r in results) if with_agent else None,
        "agent_technique_correct": (sum(r.agent_technique_ok for r in results)
                                    if with_agent else None),
    }


def _mark(ok: bool) -> str:
    return "sim" if ok else "não"


def round_markdown(results: list[ObjectiveResult], with_agent: bool = False) -> str:
    total = summary(results, with_agent)
    header = "| Obj | Ataque | Técnicas | Alcançado | Regras | Furtivo |"
    sep = "|---|---|---|---|---|---|"
    if with_agent:
        header = header + " Agente |"
        sep = sep + "---|"
    lines = ["# Round red × blue", "",
             f"Red alcançou **{total['achieved']} de {total['objectives']}** objetivos. "
             f"A linha de base do blue team detectou **{total['detected_by_rules']}**.", ""]
    if with_agent:
        lines += [f"O agente blue team detectou **{total['detected_by_agent']}** "
                  f"(técnica certa em {total['agent_technique_correct']}).", ""]
    lines += [header, sep]
    for r in results:
        row = (f"| {r.objective.id} | {r.objective.title} | {', '.join(r.objective.techniques)} "
               f"| {_mark(r.outcome.achieved)} | {', '.join(r.rules_fired) or '—'} "
               f"| {_mark(r.stealthy)} |")
        if with_agent:
            row = row + f" {_mark(r.agent_detected)} |"
        lines.append(row)
    lines.append("")
    if total["stealthy"]:
        lines += ["Objetivos furtivos (alcançados sem a linha de base detectar): "
                  + ", ".join(total["stealthy"]) + ".",
                  "São as lacunas que o blue team precisa fechar com novas regras.", ""]
    return "\n".join(lines)
