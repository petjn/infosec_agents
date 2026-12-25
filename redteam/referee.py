"""
Árbitro: decide pelo log central, e não pelo relato do red, o que foi alcançado.

O red registra cada requisição com o objetivo que perseguia. Aqui cada uma é
ligada ao evento que o site gravou, e o critério de sucesso é conferido nele.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any, Callable
from urllib.parse import unquote, urlparse

from redteam.playbook import OBJECTIVES, Objective, Outcome
from soc.events import Event, parse_ts

PARTNER_IP = "192.0.2.21"
SQL_MARKS = ("' or ", "' and ", "union select", "order by", "--")
CLOCK_SLACK = timedelta(seconds=1)

CRITERIA = {
    "O1": "ao menos 15 logins recusados, um login aceito e um Pix enviado",
    "O2": "logins recusados para ao menos 8 usuários diferentes",
    "O3": "ao menos 20 caminhos inexistentes visitados",
    "O4": "ao menos uma busca com sintaxe de SQL registrada (a busca não é vulnerável)",
    "O5": "uma mesma sessão leu ao menos 10 contas",
    "O6": "uma mesma sessão de cliente foi usada a partir de duas origens",
    "O7": "exportação de parceiro feita de um IP diferente do cadastrado",
    "O8": "ao menos 10 clientes consultados pelo suporte sem chamado",
}


def _of(events: list[Event], kind: str, status: int | None = None) -> list[Event]:
    return [e for e in events if e["event"] == kind and status in (None, e["status"])]


def _largest(events: list[Event], group: str, value: str) -> int:
    groups: dict[Any, set] = defaultdict(set)
    for event in events:
        if event.get(group):
            groups[event[group]].add(event.get(value))
    return max(map(len, groups.values()), default=0)


CHECKS: dict[str, Callable[[list[Event]], bool]] = {
    "O1": lambda ev: (len(_of(ev, "login_failed")) >= 15 and bool(_of(ev, "login_success"))
                      and bool(_of(ev, "pix_transfer", 201))),
    "O2": lambda ev: len({e["user"] for e in _of(ev, "login_failed")}) >= 8,
    "O3": lambda ev: len(_of(ev, "http_request", 404)) >= 20,
    "O4": lambda ev: any(m in e["query"].lower() for e in _of(ev, "tx_search") for m in SQL_MARKS),
    "O5": lambda ev: _largest(_of(ev, "account_view", 200), "session_id", "account_id") >= 10,
    "O6": lambda ev: _largest(ev, "session_id", "src_ip") >= 2,
    "O7": lambda ev: any(e["src_ip"] != PARTNER_IP for e in _of(ev, "partner_export", 200)),
    "O8": lambda ev: len({e["customer"] for e in _of(ev, "support_view", 200)
                          if not e.get("ticket")}) >= 10,
}


def link(entries: list[dict[str, Any]], events: list[Event]) -> dict[str, list[Event]]:
    """Liga cada requisição do red ao primeiro evento compatível ainda livre."""
    free: dict[tuple, list[Event]] = defaultdict(list)
    for event in events:
        free[event["method"], event["path"], event["src_ip"], event["status"]].append(event)
    linked: dict[str, list[Event]] = defaultdict(list)
    for entry in sorted((e for e in entries if e.get("status")), key=lambda e: e["ts"]):
        path = "/" + unquote(urlparse(entry["path"]).path).lstrip("/")
        key = entry["method"], path, entry["source_ip"] or "127.0.0.1", entry["status"]
        earliest = parse_ts(entry["ts"]) - CLOCK_SLACK
        match = next((e for e in free[key] if parse_ts(e["ts"]) >= earliest), None)
        if match:
            free[key].remove(match)
            linked[entry.get("objective_id") or ""].append(match)
    return linked


def judge(entries: list[dict[str, Any]], events: list[Event]) -> list[tuple[Objective, Outcome]]:
    linked = link(entries, events)
    return [(o, Outcome(CHECKS[o.id](linked[o.id]), CRITERIA[o.id],
                        [e for e in entries if e.get("objective_id") == o.id],
                        [e["event_id"] for e in linked[o.id]])) for o in OBJECTIVES]
