"""Um caso: o log, o contexto e as regras que o agente e o analista investigam."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from soc.events import Event, load_events, parse_ts
from soc.sigma import Alert, RuleSet, compile_selection

REPO = Path(__file__).resolve().parent.parent
RULES_DIR = REPO / "rules"
# Código que o agente pode ler para propor correções. Nada fora desta lista.
SOURCE_FILES = ("lab/web/app.py", "lab/edge/nginx.conf", "docker-compose.yml")
MAX_ROWS = 50


@dataclass
class Case:
    events: list[Event]
    context: str
    rule_texts: dict[str, str]
    alerts: list[Alert] = field(init=False)
    by_id: dict[str, Event] = field(init=False)

    def __post_init__(self) -> None:
        self.alerts = RuleSet.from_yaml(*self.rule_texts.values()).run(self.events)
        self.by_id = {e["event_id"]: e for e in self.events}

    @classmethod
    def load(cls, events_path: Path, rules_dir: Path = RULES_DIR) -> "Case":
        context_path = events_path.parent / "context.yml"
        context = context_path.read_text(encoding="utf-8") if context_path.exists() else ""
        rules = {p.name: p.read_text(encoding="utf-8") for p in sorted(rules_dir.glob("*.yml"))}
        return cls(load_events(events_path), context, rules)

    def overview(self) -> dict[str, Any]:
        kinds: dict[str, dict[str, Any]] = {}
        for event in self.events:
            kind = kinds.setdefault(event["event"], {"count": 0, "fields": set()})
            kind["count"] += 1
            kind["fields"] |= set(event)
        return {
            "total_events": len(self.events),
            "first_ts": self.events[0]["ts"] if self.events else None,
            "last_ts": self.events[-1]["ts"] if self.events else None,
            "event_types": {k: {"count": v["count"], "fields": sorted(v["fields"])}
                            for k, v in sorted(kinds.items())},
            "alerts": len(self.alerts),
            "rule_files": sorted(self.rule_texts),
            "source_files": list(SOURCE_FILES),
        }

    def alert(self, alert_id: str) -> dict[str, Any]:
        for alert in self.alerts:
            if alert.alert_id == alert_id:
                data = alert.as_dict()
                ids = data.pop("event_ids")
                return data | {"event_count": len(ids),
                               "sample_events": [self.by_id[i] for i in _sample(ids, 12)]}
        raise ValueError(f"alerta inexistente: {alert_id}")

    def alert_summaries(self) -> list[dict[str, Any]]:
        return [{"alert_id": a.alert_id, "rule_title": a.rule_title, "level": a.level,
                 "group": a.group or {k: self.by_id[a.event_ids[0]].get(k) for k in ("user", "src_ip")},
                 "first_ts": a.first_ts, "last_ts": a.last_ts, "event_count": len(a.event_ids)}
                for a in self.alerts]

    def select(self, where: dict[str, Any] | None, start: str | None,
               end: str | None) -> list[Event]:
        matches = compile_selection(where) if where else (lambda _event: True)
        low, high = _bound(start), _bound(end)
        return [e for e in self.events
                if (low is None or parse_ts(e["ts"]) >= low)
                and (high is None or parse_ts(e["ts"]) <= high) and matches(e)]

    def query(self, where: dict[str, Any] | None = None, start: str | None = None,
              end: str | None = None, offset: int = 0, limit: int = 20) -> dict[str, Any]:
        found = self.select(where, start, end)
        offset, limit = max(0, offset), max(1, min(limit, MAX_ROWS))
        return {"total": len(found), "offset": offset, "events": found[offset:offset + limit]}

    def aggregate(self, group_by: list[str], where: dict[str, Any] | None = None,
                  start: str | None = None, end: str | None = None,
                  distinct: list[str] | None = None, top: int = 20) -> dict[str, Any]:
        if not group_by:
            raise ValueError("informe pelo menos um campo em group_by")
        groups: dict[tuple, list[Event]] = defaultdict(list)
        for event in self.select(where, start, end):
            groups[tuple(event.get(f) for f in group_by)].append(event)
        rows = [{
            **dict(zip(group_by, key)), "count": len(items),
            **{f"distinct_{f}": len({e.get(f) for e in items} - {None}) for f in distinct or []},
            "first_ts": items[0]["ts"], "last_ts": items[-1]["ts"],
        } for key, items in groups.items()]
        # Com campos distintos, o primeiro deles é o sinal que interessa ordenar.
        order = f"distinct_{distinct[0]}" if distinct else "count"
        rows.sort(key=lambda r: (-r[order], -r["count"]))
        return {"total_groups": len(rows), "groups": rows[:max(1, min(top, MAX_ROWS))]}

    def test_rule(self, text: str) -> dict[str, Any]:
        """Roda uma regra nova junto das atuais, para também pegar ids repetidos."""
        RuleSet.from_yaml(*self.rule_texts.values(), text)
        alerts = RuleSet.from_yaml(text).run(self.events)
        known = {i for a in self.alerts for i in a.event_ids}
        return {"alerts": len(alerts), "samples": [{
            "group": a.group, "first_ts": a.first_ts, "last_ts": a.last_ts,
            "event_count": len(a.event_ids),
            "already_alerted_events": len(known.intersection(a.event_ids)),
            "event_ids": a.event_ids[:5]} for a in alerts[:20]]}

    @staticmethod
    def read_source(path: str) -> str:
        if path not in SOURCE_FILES:
            raise ValueError(f"arquivo não permitido; opções: {', '.join(SOURCE_FILES)}")
        return (REPO / path).read_text(encoding="utf-8")


def _bound(value: str | None) -> datetime | None:
    return parse_ts(value) if value else None


def _sample(ids: list[str], size: int) -> list[str]:
    """Começo e fim do alerta: é onde costuma estar a mudança de comportamento."""
    return ids if len(ids) <= size else ids[:size // 2] + ids[-(size // 2):]



