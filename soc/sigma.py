"""
Motor de detecção para um subconjunto do formato Sigma.

Suporta regras de evento único e correlações `event_count`, `value_count` e
`temporal`. Tudo que está fora do subconjunto gera SigmaError: uma regra nunca
é ignorada em silêncio.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

from soc.events import Event, parse_ts

LEVELS = ("informational", "low", "medium", "high", "critical")
Predicate = Callable[[Event], bool]


class SigmaError(ValueError):
    """Regra inválida ou fora do subconjunto suportado."""


# --- Seleções ---------------------------------------------------------------

def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _compare(op: str) -> Callable[[Any, Any], bool]:
    operations = {
        "gt": lambda a, b: a > b, "gte": lambda a, b: a >= b,
        "lt": lambda a, b: a < b, "lte": lambda a, b: a <= b,
    }

    def check(actual: Any, expected: Any) -> bool:
        left = _number(actual)
        return left is not None and operations[op](left, expected)

    return check


def _in_network(actual: Any, network: Any) -> bool:
    try:
        return ipaddress.ip_address(str(actual)) in network
    except ValueError:
        return False


def _equals(actual: Any, expected: Any) -> bool:
    if expected is None or actual is None:
        return actual is expected
    if isinstance(expected, str):
        return fnmatch.fnmatchcase(str(actual).lower(), _escape_brackets(expected.lower()))
    return actual == expected


def _escape_brackets(pattern: str) -> str:
    # No Sigma só `*` e `?` são curingas; o fnmatch também trataria `[`.
    return pattern.replace("[", "[[]")


_OPERATORS: dict[str, Callable[[Any, Any], bool]] = {
    "contains": lambda a, b: a is not None and str(b).lower() in str(a).lower(),
    "startswith": lambda a, b: a is not None and str(a).lower().startswith(str(b).lower()),
    "endswith": lambda a, b: a is not None and str(a).lower().endswith(str(b).lower()),
    "re": lambda a, b: a is not None and b.search(str(a)) is not None,
    "cidr": _in_network,
    "exists": lambda a, b: (a is not None) == b,
    **{op: _compare(op) for op in ("gt", "gte", "lt", "lte")},
}


def _prepare(operator: str, value: Any, key: str) -> Any:
    """Valida o valor esperado e deixa pronto para a comparação."""
    try:
        if operator == "re":
            return re.compile(str(value))
        if operator == "cidr":
            return ipaddress.ip_network(str(value))
    except (re.error, ValueError) as exc:
        raise SigmaError(f"valor inválido em '{key}': {exc}") from exc
    if operator in ("gt", "gte", "lt", "lte") and _number(value) is None:
        raise SigmaError(f"'{key}' exige um número, recebeu {value!r}")
    if operator == "exists" and not isinstance(value, bool):
        raise SigmaError(f"'{key}' exige true ou false")
    return value


def _compile_field(key: str, expected: Any) -> Predicate:
    name, *modifiers = str(key).split("|")
    match_all = "all" in modifiers
    operators = [m for m in modifiers if m != "all"]
    if len(operators) > 1:
        raise SigmaError(f"combinação de modificadores não suportada em '{key}'")
    operator = operators[0] if operators else ""
    if operator and operator not in _OPERATORS:
        raise SigmaError(f"modificador '{operator}' não suportado em '{key}'")
    values = expected if isinstance(expected, list) else [expected]
    if not values or any(isinstance(v, (dict, list)) for v in values):
        raise SigmaError(f"valor inválido em '{key}'")
    prepared = [_prepare(operator, v, key) for v in values]
    compare = _OPERATORS.get(operator, _equals)
    combine = all if match_all else any
    return lambda event: combine(compare(event.get(name), v) for v in prepared)


def compile_selection(selection: Any) -> Predicate:
    """Mapa = E entre campos; lista de mapas = OU entre mapas."""
    if isinstance(selection, list) and selection:
        options = [compile_selection(item) for item in selection]
        return lambda event: any(option(event) for option in options)
    if isinstance(selection, dict) and selection:
        checks = [_compile_field(key, value) for key, value in selection.items()]
        return lambda event: all(check(event) for check in checks)
    raise SigmaError("a seleção precisa ser um mapa ou uma lista de mapas não vazia")


# --- Condições --------------------------------------------------------------

class _Condition:
    """Analisador descendente: or < and < not < (parênteses | seleção | N of x)."""

    def __init__(self, text: str, selections: dict[str, Predicate]):
        self.tokens = re.findall(r"\(|\)|[^\s()]+", text)
        self.selections = selections
        self.position = 0

    def compile(self) -> Predicate:
        predicate = self._or()
        if self.position != len(self.tokens):
            raise SigmaError(f"condição inválida perto de '{self.tokens[self.position]}'")
        return predicate

    def _peek(self) -> str:
        return self.tokens[self.position] if self.position < len(self.tokens) else ""

    def _next(self) -> str:
        token = self._peek()
        if not token:
            raise SigmaError("condição incompleta")
        self.position += 1
        return token

    def _or(self) -> Predicate:
        parts = [self._and()]
        while self._peek().lower() == "or":
            self._next()
            parts.append(self._and())
        return lambda event: any(p(event) for p in parts)

    def _and(self) -> Predicate:
        parts = [self._not()]
        while self._peek().lower() == "and":
            self._next()
            parts.append(self._not())
        return lambda event: all(p(event) for p in parts)

    def _not(self) -> Predicate:
        if self._peek().lower() == "not":
            self._next()
            inner = self._not()
            return lambda event: not inner(event)
        return self._atom()

    def _atom(self) -> Predicate:
        token = self._next()
        if token == "(":
            inner = self._or()
            if self._next() != ")":
                raise SigmaError("parêntese não fechado na condição")
            return inner
        if token.lower() in ("1", "all") and self._peek().lower() == "of":
            self._next()
            pattern = self._next()
            names = [n for n in self.selections if pattern == "them" or fnmatch.fnmatch(n, pattern)]
            if not names:
                raise SigmaError(f"nenhuma seleção corresponde a '{pattern}'")
            chosen = [self.selections[n] for n in names]
            combine = all if token.lower() == "all" else any
            return lambda event: combine(p(event) for p in chosen)
        if token not in self.selections:
            raise SigmaError(f"seleção '{token}' não definida")
        return self.selections[token]


# --- Regras -----------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    title: str
    level: str
    source: dict[str, Any]
    predicate: Predicate


@dataclass(frozen=True)
class Correlation:
    id: str
    name: str
    title: str
    level: str
    source: dict[str, Any]
    kind: str
    rules: tuple[str, ...]
    group_by: tuple[str, ...]
    timespan: timedelta
    threshold: Callable[[int], bool] | None
    value_field: str | None


@dataclass
class Alert:
    rule_id: str
    rule_title: str
    level: str
    group: dict[str, Any]
    first_ts: str
    last_ts: str
    event_ids: list[str]
    alert_id: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id, "rule_id": self.rule_id, "rule_title": self.rule_title,
            "level": self.level, "group": self.group, "first_ts": self.first_ts,
            "last_ts": self.last_ts, "event_ids": self.event_ids,
        }


_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def _timespan(value: Any) -> timedelta:
    match = re.fullmatch(r"([1-9]\d{0,5})([smhd])", str(value))
    if not match:
        raise SigmaError(f"timespan inválido: {value!r} (use, por exemplo, 5m ou 1h)")
    return timedelta(**{_UNITS[match[2]]: int(match[1])})


def _threshold(condition: dict[str, Any]) -> Callable[[int], bool]:
    checks = {k: v for k, v in condition.items() if k != "field"}
    if not checks or not set(checks) <= {"gt", "gte", "lt", "lte", "eq"}:
        raise SigmaError("condition da correlação precisa de gt, gte, lt, lte ou eq")
    if any(not isinstance(v, int) or isinstance(v, bool) for v in checks.values()):
        raise SigmaError("o limite da correlação precisa ser um número inteiro")
    operations = {
        "gt": int.__gt__, "gte": int.__ge__, "lt": int.__lt__, "lte": int.__le__, "eq": int.__eq__,
    }
    return lambda n: all(operations[op](n, limit) for op, limit in checks.items())


def _header(doc: dict[str, Any]) -> dict[str, str]:
    title = doc.get("title")
    if not isinstance(title, str) or not title:
        raise SigmaError("toda regra precisa de 'title'")
    identifier = str(doc.get("id") or doc.get("name") or "")
    if not identifier:
        raise SigmaError(f"a regra '{title}' precisa de 'id' ou 'name'")
    level = str(doc.get("level", "medium"))
    if level not in LEVELS:
        raise SigmaError(f"level inválido em '{title}': {level}")
    return {"id": identifier, "name": str(doc.get("name") or identifier), "title": title,
            "level": level}


def _parse_rule(doc: dict[str, Any]) -> Rule:
    detection = doc.get("detection")
    if not isinstance(detection, dict) or not isinstance(detection.get("condition"), str):
        raise SigmaError("a regra precisa de 'detection' com uma 'condition' em texto")
    selections = {k: compile_selection(v) for k, v in detection.items() if k != "condition"}
    predicate = _Condition(detection["condition"], selections).compile()
    return Rule(**_header(doc), source=doc, predicate=predicate)


def _parse_correlation(doc: dict[str, Any]) -> Correlation:
    spec = doc["correlation"]
    if not isinstance(spec, dict):
        raise SigmaError("'correlation' precisa ser um mapa")
    kind = spec.get("type")
    if kind not in ("event_count", "value_count", "temporal"):
        raise SigmaError(f"tipo de correlação não suportado: {kind!r}")
    rules = spec.get("rules")
    rules = [rules] if isinstance(rules, str) else rules
    group_by = spec.get("group-by")
    group_by = [group_by] if isinstance(group_by, str) else group_by
    if not rules or not group_by:
        raise SigmaError("a correlação precisa de 'rules' e 'group-by'")
    condition = spec.get("condition") or {}
    threshold = None
    if kind == "temporal":
        if len(set(rules)) < 2:
            raise SigmaError("a correlação temporal precisa de pelo menos duas regras")
    else:
        threshold = _threshold(condition)
    value_field = condition.get("field")
    if kind == "value_count" and not value_field:
        raise SigmaError("value_count precisa de condition.field")
    return Correlation(**_header(doc), source=doc, kind=kind, rules=tuple(rules),
                       group_by=tuple(group_by), timespan=_timespan(spec.get("timespan")),
                       threshold=threshold, value_field=value_field)


@dataclass
class RuleSet:
    rules: dict[str, Rule] = field(default_factory=dict)
    correlations: list[Correlation] = field(default_factory=list)

    @classmethod
    def from_yaml(cls, *texts: str) -> "RuleSet":
        ruleset = cls()
        for text in texts:
            ruleset._add(text)
        ruleset._check_references()
        return ruleset

    @classmethod
    def from_dir(cls, *directories: Path) -> "RuleSet":
        paths = [p for d in directories for p in sorted(Path(d).glob("*.yml"))]
        return cls.from_yaml(*(p.read_text(encoding="utf-8") for p in paths))

    def _add(self, text: str) -> None:
        try:
            documents = [d for d in yaml.safe_load_all(text) if d is not None]
        except yaml.YAMLError as exc:
            raise SigmaError(f"YAML inválido: {exc}") from exc
        if not documents:
            raise SigmaError("arquivo de regra vazio")
        for doc in documents:
            if not isinstance(doc, dict):
                raise SigmaError("cada documento da regra precisa ser um mapa")
            if "correlation" in doc:
                self._register(_parse_correlation(doc))
            else:
                self._register(_parse_rule(doc))

    def _register(self, item: Rule | Correlation) -> None:
        used = {i for r in (*self.rules.values(), *self.correlations) for i in (r.id, r.name)}
        if {item.id, item.name} & used:
            raise SigmaError(f"id ou name repetido: {item.name}")
        if isinstance(item, Rule):
            self.rules[item.name] = item
        else:
            self.correlations.append(item)

    def _resolve(self, reference: str) -> Rule:
        for rule in self.rules.values():
            if reference in (rule.name, rule.id):
                return rule
        raise SigmaError(f"a correlação cita uma regra inexistente: {reference}")

    def _check_references(self) -> None:
        for correlation in self.correlations:
            for reference in correlation.rules:
                self._resolve(reference)

    def run(self, events: Iterable[Event]) -> list[Alert]:
        """Avalia as regras e devolve os alertas em ordem cronológica."""
        ordered = [(parse_ts(e["ts"]), e) for e in events]
        ordered.sort(key=lambda pair: pair[0])
        hits = {name: [(ts, e) for ts, e in ordered if rule.predicate(e)]
                for name, rule in self.rules.items()}
        # Como no Sigma, a regra usada por uma correlação só alerta sozinha
        # quando a correlação declara `generate: true`.
        silent = {self._resolve(r).name for c in self.correlations for r in c.rules
                  if not c.source["correlation"].get("generate", False)}
        alerts = [
            Alert(rule.id, rule.title, rule.level, {}, e["ts"], e["ts"], [e["event_id"]])
            for name, rule in self.rules.items() if name not in silent for _, e in hits[name]
        ]
        for correlation in self.correlations:
            alerts.extend(self._correlate(correlation, hits))
        alerts.sort(key=lambda a: (parse_ts(a.first_ts), a.rule_id, a.event_ids[0]))
        for number, alert in enumerate(alerts, 1):
            alert.alert_id = f"AL-{number:03d}"
        return alerts

    def _correlate(self, correlation: Correlation,
                   hits: dict[str, list[tuple[datetime, Event]]]) -> list[Alert]:
        groups: dict[tuple, list[tuple[datetime, Event, str]]] = defaultdict(list)
        names = {self._resolve(r).name for r in correlation.rules}
        for name in sorted(names):
            for ts, event in hits[name]:
                key = tuple(event.get(f) for f in correlation.group_by)
                if None not in key:
                    groups[key].append((ts, event, name))
        alerts = []
        for key, items in groups.items():
            items.sort(key=lambda item: item[0])
            for burst in _bursts(items, correlation, names):
                alerts.append(Alert(
                    correlation.id, correlation.title, correlation.level,
                    dict(zip(correlation.group_by, key)), burst[0]["ts"], burst[-1]["ts"],
                    [e["event_id"] for e in burst],
                ))
        return alerts


def _bursts(items: list[tuple[datetime, Event, str]], correlation: Correlation,
            names: set[str]) -> list[list[Event]]:
    """Janela deslizante; janelas que se sobrepõem viram um alerta só."""
    window: deque[tuple[datetime, Event, str]] = deque()
    bursts: list[dict[str, Event]] = []
    current: dict[str, Event] = {}
    for item in items:
        window.append(item)
        while item[0] - window[0][0] > correlation.timespan:
            window.popleft()
        if not _window_matches(window, correlation, names):
            continue
        if not current or not any(e["event_id"] in current for _, e, _ in window):
            current = {}
            bursts.append(current)
        current.update({e["event_id"]: e for _, e, _ in window})
    return [sorted(b.values(), key=lambda e: parse_ts(e["ts"])) for b in bursts]


def _window_matches(window: Iterable[tuple[datetime, Event, str]], correlation: Correlation,
                    names: set[str]) -> bool:
    if correlation.kind == "temporal":
        return {name for _, _, name in window} == names
    if correlation.kind == "value_count":
        values = {e.get(correlation.value_field) for _, e, _ in window} - {None}
        return correlation.threshold(len(values))
    return correlation.threshold(sum(1 for _ in window))
