import json

import pytest
from sigma.collection import SigmaCollection

from soc.case import RULES_DIR
from soc.events import load_events
from soc.generator import PRESETS, generate
from soc.scorer import load_labels, score_alerts
from soc.sigma import RuleSet


@pytest.mark.parametrize("path", sorted(RULES_DIR.glob("*.yml")), ids=lambda p: p.stem)
def test_rules_are_valid_sigma(path):
    """A biblioteca oficial também aceita as regras: elas servem fora deste motor."""
    collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
    assert not collection.errors


def test_dataset_is_reproducible(tmp_path, dev):
    seed, start = PRESETS["dev"]
    generate(tmp_path, seed, start)
    for name in ("events.jsonl", "context.yml", "labels.json"):
        assert (tmp_path / name).read_bytes() == (dev / name).read_bytes()


def test_labels_are_consistent_and_never_reach_the_log(dev):
    events, labels = load_events(dev / "events.jsonl"), load_labels(dev)
    ids = [e["event_id"] for e in events]
    labelled = [i for items in labels.values() for item in items for i in item["event_ids"]]
    assert len(ids) == len(set(ids))
    assert len(labelled) == len(set(labelled)) and set(labelled) <= set(ids)
    assert not {"label", "malicious", "incident", "_events"} & {k for e in events for k in e}


@pytest.mark.parametrize("name", PRESETS)
def test_baseline_leaves_known_gaps(datasets, name):
    path = datasets[name]
    score = score_alerts(RuleSet.from_dir(RULES_DIR).run(load_events(path / "events.jsonl")),
                         load_labels(path))
    assert (score["incidents_detected"], score["incidents"]) == (5, 8)
    assert score["false_alerts"] > 0


def test_clean_dataset_has_no_incidents(tmp_path):
    seed, start = PRESETS["dev"]
    generate(tmp_path, seed, start, incidents=False)
    assert json.loads((tmp_path / "labels.json").read_text(encoding="utf-8"))["incidents"] == []
