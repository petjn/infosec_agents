"""Formato do relatório do agente e as verificações feitas antes de aceitá-lo."""
from __future__ import annotations

from collections import Counter
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from soc.case import Case
from soc.sigma import RuleSet, SigmaError

IncidentType = Literal[
    "account_takeover", "api_key_abuse", "broken_object_access", "brute_force",
    "credential_stuffing", "data_exfiltration", "denial_of_service", "injection_attempt",
    "insider_misuse", "malware", "password_spraying", "payment_fraud", "session_hijacking",
    "web_scanning", "other",
]
Technique = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]
RuleFile = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{3,60}\.yml$")]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AlertVerdict(_Model):
    alert_id: str
    verdict: Literal["true_positive", "false_positive"]
    reason: str = Field(min_length=10)


class Entities(_Model):
    src_ips: list[str] = []
    users: list[str] = []
    sessions: list[str] = []
    api_keys: list[str] = []


class Incident(_Model):
    title: str
    type: IncidentType
    severity: Literal["low", "medium", "high", "critical"]
    techniques: list[Technique] = Field(min_length=1, description="IDs do MITRE ATT&CK")
    summary: str
    entities: Entities
    evidence_event_ids: list[str] = Field(
        min_length=1, max_length=60, description="event_id reais que sustentam a conclusão")
    containment: list[str] = Field(description="Ações sugeridas; uma pessoa decide executar")


class ProposedRule(_Model):
    filename: RuleFile
    rationale: str
    yaml: str


class Fix(_Model):
    title: str
    component: str = Field(description="Arquivo e função ou serviço afetado")
    recommendation: str
    patch: str | None = Field(default=None, description="Diff opcional, para revisão humana")


class Report(_Model):
    executive_summary: str
    verdicts: list[AlertVerdict]
    incidents: list[Incident]
    proposed_rules: list[ProposedRule] = []
    fixes: list[Fix] = []
    open_questions: list[str] = Field(default=[], description="O que o log não permite concluir")


def problems(report: Report, case: Case) -> list[str]:
    """Erros que o próprio agente consegue corrigir. Lista vazia = aceito."""
    found = []
    expected = {a.alert_id for a in case.alerts}
    counts = Counter(v.alert_id for v in report.verdicts)
    if missing := sorted(expected - counts.keys()):
        found.append(f"alertas sem veredito: {', '.join(missing)}")
    if unknown := sorted(counts.keys() - expected):
        found.append(f"alertas inexistentes: {', '.join(unknown)}")
    if repeated := sorted(a for a, n in counts.items() if n > 1):
        found.append(f"alertas com mais de um veredito: {', '.join(repeated)}")
    for incident in report.incidents:
        if invented := [i for i in incident.evidence_event_ids if i not in case.by_id]:
            found.append(f"'{incident.title}' cita eventos inexistentes: {', '.join(invented)}")
    names = Counter(r.filename for r in report.proposed_rules)
    for name, count in names.items():
        if count > 1 or name in case.rule_texts:
            found.append(f"nome de regra já usado: {name}")
    accepted = list(case.rule_texts.values())
    for rule in report.proposed_rules:
        try:
            RuleSet.from_yaml(*accepted, rule.yaml)
            accepted.append(rule.yaml)
        except SigmaError as exc:
            found.append(f"regra {rule.filename}: {exc}")
    return found


def to_markdown(report: Report) -> str:
    verdicts = Counter(v.verdict for v in report.verdicts)
    lines = ["# Relatório do blue team", "", report.executive_summary, "", "## Incidentes", ""]
    for number, item in enumerate(report.incidents, 1):
        entities = [f"{k}: {', '.join(v)}" for k, v in item.entities.model_dump().items() if v]
        lines += [f"### {number}. {item.title}", "",
                  f"**{item.type}**, severidade **{item.severity}**, {', '.join(item.techniques)}", "",
                  item.summary, "", *(f"- {e}" for e in entities),
                  f"- evidências ({len(item.evidence_event_ids)}): "
                  + ", ".join(f"`{i}`" for i in item.evidence_event_ids[:8]), "",
                  "Contenção sugerida:", "", *(f"- [ ] {c}" for c in item.containment), ""]
    lines += ["## Triagem dos alertas", "",
              f"{verdicts['true_positive']} verdadeiros, {verdicts['false_positive']} falsos.", ""]
    lines += [f"- {v.alert_id}, {v.verdict}: {v.reason}" for v in report.verdicts]
    lines += ["", "## Regras propostas (inativas até `python -m soc promote`)", ""]
    lines += [f"- `{r.filename}`: {r.rationale}" for r in report.proposed_rules]
    lines += ["", "## Correções propostas", ""]
    for fix in report.fixes:
        lines += [f"### {fix.title}", "", f"Componente: {fix.component}", "", fix.recommendation, ""]
        if fix.patch:
            lines += ["~~~diff", fix.patch, "~~~", ""]
    lines += ["## Perguntas em aberto", "", *(f"- {q}" for q in report.open_questions), ""]
    return "\n".join(lines)
