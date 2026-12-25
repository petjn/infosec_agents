"""Formato do relatório do agente e as verificações feitas antes de aceitá-lo."""
from __future__ import annotations

from collections import Counter
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from soc.case import Case
from soc.events import parse_ts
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


class Step(_Model):
    event_id: str = Field(description="Um event_id de evidence_event_ids ou context_event_ids")
    action: str = Field(description="O que o evento mostra; o horário é preenchido pelo log")


class Count(_Model):
    what: str = Field(description="O que o número conta")
    where: dict[str, Any] = Field(min_length=1, description="Filtro de query_events que o reproduz")
    start: str | None = None
    end: str | None = None
    total: int


class Incident(_Model):
    title: str
    type: IncidentType
    severity: Literal["low", "medium", "high", "critical"]
    techniques: list[Technique] = Field(min_length=1, description="IDs do MITRE ATT&CK")
    summary: str
    entities: Entities
    evidence_event_ids: list[str] = Field(
        min_length=1, max_length=60, description="event_id reais que fazem parte da ação suspeita")
    context_event_ids: list[str] = Field(
        default=[], description="event_id legítimos, usados só para comparação")
    timeline: list[Step] = Field(min_length=1, description="Etapas na ordem em que ocorreram")
    counts: list[Count] = Field(description="Toda contagem citada no texto, para conferência")
    hypotheses: list[str] = Field(
        description="O que você supõe e nem o log nem o contexto mostram, e como confirmar")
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


def _unverified(incident: Incident, case: Case) -> list[str]:
    """Ordem e contagens que o log desmente."""
    found, name = [], f"'{incident.title}'"
    evidence, context = set(incident.evidence_event_ids), set(incident.context_event_ids)
    if both := sorted(evidence & context):
        found.append(f"{name} usa o mesmo evento como evidência e contexto: {', '.join(both)}")
    if invented := sorted(context - case.by_id.keys()):
        found.append(f"{name} cita contexto inexistente: {', '.join(invented)}")
    steps = [s.event_id for s in incident.timeline]
    if loose := [i for i in steps if i not in evidence | context]:
        found.append(f"{name}: eventos da timeline fora das evidências: {', '.join(loose)}")
    known = [i for i in steps if i in case.by_id]
    for before, after in zip(known, known[1:]):
        if parse_ts(case.by_id[before]["ts"]) > parse_ts(case.by_id[after]["ts"]):
            found.append(f"{name}: timeline fora de ordem, {after} ocorreu antes de {before}")
    for count in incident.counts:
        try:
            total = len(case.select(count.where, count.start, count.end))
        except ValueError as exc:
            found.append(f"{name}: filtro inválido em '{count.what}': {exc}")
            continue
        if total != count.total:
            found.append(f"{name}: '{count.what}' informa {count.total}, mas o filtro devolve {total}")
    return found


def uncited_activity(report: Report, case: Case, top: int = 40) -> list[dict[str, Any]]:
    """Eventos fora do relatório que dividem usuário, sessão, chave ou IP com ele.

    Usa só o log. Pode ser atividade legítima da vítima ou uma etapa esquecida:
    quem decide é o agente. Quem só aparece em login recusado não conta como elo.
    """
    evidence = {i for n in report.incidents for i in n.evidence_event_ids}
    cited = evidence | {i for n in report.incidents for i in n.context_event_ids}
    fields = ("user", "session_id", "api_key_id", "src_ip")
    links = {(f, e[f]) for e in (case.by_id[i] for i in evidence if i in case.by_id)
             for f in fields
             if e.get(f) and not (f == "user" and e["event"] == "login_failed")}
    origins = {value for field, value in links if field == "src_ip"}
    groups: dict[tuple, list[dict[str, Any]]] = {}
    for event in case.events:
        shared = [f for f in fields if (f, event.get(f)) in links]
        if shared and event["event_id"] not in cited:
            key = event.get("src_ip"), event["event"], event.get("user"), tuple(shared)
            groups.setdefault(key, []).append(event)
    rows = [{"src_ip": ip, "event": kind, "user": user, "shared": list(shared),
             "count": len(items), "first_ts": items[0]["ts"], "last_ts": items[-1]["ts"],
             "sample_event_ids": [e["event_id"] for e in items[:3]]}
            for (ip, kind, user, shared), items in groups.items()]
    # Primeiro as origens que o relatório não menciona.
    return sorted(rows, key=lambda r: (r["src_ip"] in origins, r["first_ts"]))[:top]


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
        found += _unverified(incident, case)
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


def to_markdown(report: Report, case: Case) -> str:
    verdicts = Counter(v.verdict for v in report.verdicts)
    lines = ["# Relatório do blue team", "", report.executive_summary, "", "## Incidentes", ""]
    for number, item in enumerate(report.incidents, 1):
        entities = [f"{k}: {', '.join(v)}" for k, v in item.entities.model_dump().items() if v]
        lines += [f"### {number}. {item.title}", "",
                  f"**{item.type}**, severidade **{item.severity}**, {', '.join(item.techniques)}", "",
                  item.summary, "", "Sequência (horário do log, UTC):", "",
                  *(f"- {case.by_id[s.event_id]['ts']} `{s.event_id}`: {s.action}"
                    for s in item.timeline), "", *(f"- {e}" for e in entities),
                  *(f"- contagem conferida: {c.what}, {c.total}" for c in item.counts),
                  *(f"- **hipótese, não comprovada:** {h}" for h in item.hypotheses),
                  f"- evidências ({len(item.evidence_event_ids)}): "
                  + ", ".join(f"`{i}`" for i in item.evidence_event_ids[:8]),
                  *([f"- contexto legítimo: {', '.join(f'`{i}`' for i in item.context_event_ids[:8])}"]
                    if item.context_event_ids else []), "",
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
