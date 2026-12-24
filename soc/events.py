"""Leitura e gravação do log central (JSON Lines, um evento por linha)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

Event = dict[str, Any]

# O Brasil não adota mais horário de verão, então o deslocamento é fixo.
LOCAL_TZ = timezone(timedelta(hours=-3))


def parse_ts(value: str) -> datetime:
    """Converte ISO 8601 em datetime com fuso; sem fuso, assume UTC."""
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def format_ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def load_events(path: Path) -> list[Event]:
    events: list[Event] = []
    with open(path, encoding="utf-8") as fh:
        for number, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}, linha {number}: JSON inválido ({exc})") from exc
    events.sort(key=lambda e: parse_ts(e["ts"]))
    return events


def write_events(path: Path, events: Iterable[Event]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for event in events:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
