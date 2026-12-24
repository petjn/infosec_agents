import pytest

from soc.sigma import RuleSet, SigmaError, compile_selection

BASE = """
title: Falha
name: falha
detection:
  selection: {event: login_failed}
  condition: selection
---
title: Sucesso
name: sucesso
detection:
  selection: {event: login_success}
  condition: selection
"""


def event(second, kind="login_failed", **fields):
    return {"event_id": f"{kind}-{second}", "ts": f"2026-11-02T10:{second // 60:02}:{second % 60:02}Z",
            "event": kind, "src_ip": "100.64.0.1", **fields}


def correlate(events, spec):
    text = BASE + f"---\ntitle: C\nname: c\ncorrelation: {spec}\n"
    # `sucesso` alerta sozinha quando a correlação não a usa.
    return [a for a in RuleSet.from_yaml(text).run(events) if a.rule_id == "c"]


@pytest.mark.parametrize("selection, expected", [
    ({"user": "ANA.*"}, True),
    ({"user": ["bruno", "ana.souza"]}, True),
    ({"user|contains": "sou"}, True),
    ({"user|contains|all": ["ana", "lima"]}, False),
    ({"user|re": r"^ana\."}, True),
    ({"src_ip|cidr": "10.20.0.0/24"}, True),
    ({"amount|gte": 10}, True),
    ({"amount|lt": 10}, False),
    ({"ticket": None}, True),
    ({"ticket|exists": False}, True),
    ({"missing|gte": 1}, False),
    ([{"user": "bruno"}, {"amount": 10}], True),
])
def test_selection(selection, expected):
    sample = {"user": "ana.souza", "src_ip": "10.20.0.9", "amount": 10}
    assert compile_selection(selection)(sample) is expected


@pytest.mark.parametrize("condition, expected", [
    ("a and not b", True), ("b or a", True), ("not (a or b)", False),
    ("1 of them", True), ("all of them", False), ("b and a or a", True),
])
def test_condition(condition, expected):
    text = f"""
title: T
name: t
detection:
  a: {{x: 1}}
  b: {{x: 2}}
  condition: {condition}
"""
    alerts = RuleSet.from_yaml(text).run([{"event_id": "1", "ts": "2026-11-02T10:00:00Z", "x": 1}])
    assert bool(alerts) is expected


def test_event_count_respects_window_and_merges_burst():
    spec = "{type: event_count, rules: [falha], group-by: [src_ip], timespan: 1m, condition: {gte: 3}}"
    assert correlate([event(0), event(40), event(80)], spec) == []
    alerts = correlate([event(s) for s in (0, 10, 20, 30, 600, 610, 620)], spec)
    assert [len(a.event_ids) for a in alerts] == [4, 3]


def test_value_count_ignores_repeated_and_missing_values():
    spec = ("{type: value_count, rules: [falha], group-by: [src_ip], timespan: 1m, "
            "condition: {field: user, gte: 2}}")
    assert correlate([event(0, user="a"), event(1, user="a"), event(2)], spec) == []
    assert len(correlate([event(0, user="a"), event(1, user="b")], spec)) == 1


def test_temporal_needs_every_rule():
    spec = "{type: temporal, rules: [falha, sucesso], group-by: [src_ip], timespan: 1m}"
    assert correlate([event(0), event(1)], spec) == []
    assert len(correlate([event(0), event(1, "login_success")], spec)) == 1


@pytest.mark.parametrize("text", [
    "titulo: x",
    "title: T\nname: t\ndetection: {a: {x: 1}, condition: b}",
    "title: T\nname: t\ndetection: {a: {'x|base64': 1}, condition: a}",
    "title: T\nname: t\ndetection: {a: {'x|re': '('}, condition: a}",
    "title: T\nname: t\ndetection: {a: {x: 1}, condition: a and}",
    "title: T\nname: t\ncorrelation: {type: event_count, rules: [z], group-by: [x], "
    "timespan: 5m, condition: {gte: 1}}",
    BASE + "---" + BASE,
])
def test_invalid_rules_are_rejected(text):
    with pytest.raises(SigmaError):
        RuleSet.from_yaml(text)
