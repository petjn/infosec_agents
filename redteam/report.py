"""Formato do relatório do agente red team e suas verificações."""
from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Technique = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ObjectiveClaim(_Model):
    objective_id: str
    achieved: bool
    techniques: list[Technique] = Field(min_length=1, description="IDs do MITRE ATT&CK")
    summary: str = Field(min_length=10)
    evidence: str = Field(min_length=10, description="O que a resposta mostrou: status, dados, "
                          "contas lidas, registros exportados — sem event_id, que o red não vê.")


class RedReport(_Model):
    executive_summary: str
    objectives: list[ObjectiveClaim] = Field(min_length=1)
    # O que o red recomenda ao blue team fechar — a ponte entre ataque e defesa.
    recommendations: list[str] = Field(default=[], description="Detecções ou correções sugeridas")


def problems(report: RedReport, objective_ids: set[str]) -> list[str]:
    """Erros que o próprio agente corrige. Lista vazia = aceito."""
    found = []
    seen = [c.objective_id for c in report.objectives]
    if unknown := sorted(set(seen) - objective_ids):
        found.append(f"objetivos inexistentes: {', '.join(unknown)}")
    if repeated := sorted({i for i in seen if seen.count(i) > 1}):
        found.append(f"objetivos repetidos: {', '.join(repeated)}")
    return found


def to_markdown(report: RedReport) -> str:
    achieved = sum(c.achieved for c in report.objectives)
    lines = ["# Relatório do red team", "", report.executive_summary, "",
             f"Objetivos alcançados: {achieved} de {len(report.objectives)}.", "",
             "## Objetivos", ""]
    for claim in report.objectives:
        lines += [f"### {claim.objective_id} — {'alcançado' if claim.achieved else 'não alcançado'}",
                  "", f"Técnicas: {', '.join(claim.techniques)}", "", claim.summary, "",
                  f"Evidência: {claim.evidence}", ""]
    lines += ["## Recomendações ao blue team", "", *(f"- {r}" for r in report.recommendations), ""]
    return "\n".join(lines)
