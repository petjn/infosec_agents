"""
Orquestra um round completo: o red ataca o laboratório ao vivo, o blue detecta,
e o placar compara os dois lados.

No modo padrão (scripted) a execução é determinística e não usa modelo nenhum:
sobe o laboratório em processo, roda o manual de ataque, passa os eventos ao
vivo pelas regras Sigma da linha de base e pontua. Com `--with-agent`, também
roda o agente blue team (pelo Claude Code, com o login do usuário) sobre os
mesmos eventos e mede o que ele pegou.
"""
from __future__ import annotations

import json
import random
import shutil
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from redteam.harness import PARTNER_KEY, live_lab
from redteam.playbook import OBJECTIVES, Lab, Objective, Outcome
from redteam.referee import judge
from redteam.scorer import ObjectiveResult, round_markdown, score_round, summary
from soc.case import REPO, RULES_DIR
from soc.events import load_events
from soc.sigma import RuleSet

RUNS = REPO / "runs-red"


def run_playbook(lab: Lab, seed: int) -> list[tuple[Objective, Outcome]]:
    """Roda os oito objetivos contra o alvo, em ordem, com semente fixa."""
    rng = random.Random(seed)
    return [(objective, objective.run(lab, rng)) for objective in OBJECTIVES]


def _trace(objectives: list[tuple[Objective, Outcome]]) -> list[dict[str, Any]]:
    return [{"id": o.id, "title": o.title, "type": o.type, "techniques": list(o.techniques),
             "expected_rule": o.expected_rule, "achieved": out.achieved, "detail": out.detail,
             "requests": out.requests, "sources": out.sources,
             "window": list(out.window)} for o, out in objectives]


def _blue_agent_incidents(events_path: Path, out_dir: Path, model: str) -> list[dict[str, Any]]:
    """Roda o agente blue team sobre os eventos ao vivo e devolve seus incidentes."""
    from soc import runner

    run_dir = runner.investigate(events_path, model)
    report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    for name in ("report.md", "report.json", "transcript.jsonl"):
        if (run_dir / name).exists():
            shutil.copy(run_dir / name, out_dir / f"blue_{name}")
    return report.get("incidents", [])


@dataclass
class RoundReport:
    results: list[ObjectiveResult]
    with_agent: bool

    def write(self, out_dir: Path) -> None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "score.md").write_text(
            round_markdown(self.results, self.with_agent), encoding="utf-8")
        payload = {
            "generated": datetime.now().isoformat(timespec="seconds"),
            "summary": summary(self.results, self.with_agent),
            "objectives": [{
                "id": r.objective.id, "title": r.objective.title,
                "techniques": list(r.objective.techniques),
                "expected_rule": r.objective.expected_rule,
                "achieved": r.outcome.achieved, "detail": r.outcome.detail,
                "requests": r.outcome.requests, "sources": r.outcome.sources,
                "live_events": len(r.event_ids),
                "detected_by_rules": r.rules_fired,
                "stealthy": r.stealthy,
                "detected_by_agent": r.agent_detected,
                "agent_technique_ok": r.agent_technique_ok,
            } for r in self.results],
        }
        (out_dir / "round.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def scripted_round(out_dir: Path, seed: int = 1, with_agent: bool = False,
                   model: str = "claude-opus-5-6") -> RoundReport:
    out_dir.mkdir(parents=True, exist_ok=True)
    events_path = out_dir / "events.jsonl"
    with live_lab(events_path) as base_url:
        objectives = run_playbook(Lab(base_url, PARTNER_KEY), seed)
    events = load_events(events_path)
    # Quem decide o que foi alcançado é o árbitro, pelo log.
    entries = [e | {"objective_id": o.id} for o, out in objectives for e in out.trace]
    objectives = judge(entries, events)
    alerts = RuleSet.from_dir(RULES_DIR).run(events)
    (out_dir / "red_trace.json").write_text(
        json.dumps(_trace(objectives), ensure_ascii=False, indent=2), encoding="utf-8")
    incidents = _blue_agent_incidents(events_path, out_dir, model) if with_agent else None
    results = score_round(objectives, events, alerts, incidents)
    report = RoundReport(results, with_agent)
    report.write(out_dir)
    return report


def attack(lab: Lab, seed: int, out_dir: Path) -> list[tuple[Objective, Outcome]]:
    """Ataca um alvo já no ar (ex.: o laboratório com Docker) e grava o trace."""
    out_dir.mkdir(parents=True, exist_ok=True)
    objectives = run_playbook(lab, seed)
    (out_dir / "red_trace.json").write_text(
        json.dumps(_trace(objectives), ensure_ascii=False, indent=2), encoding="utf-8")
    return objectives


def new_run_dir() -> Path:
    return RUNS / datetime.now().strftime("%Y%m%d-%H%M%S")
