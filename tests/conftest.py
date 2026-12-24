from pathlib import Path

import pytest

from soc.case import Case
from soc.generator import PRESETS, generate


@pytest.fixture(scope="session")
def datasets(tmp_path_factory) -> dict[str, Path]:
    root = tmp_path_factory.mktemp("datasets")
    for name, (seed, start) in PRESETS.items():
        generate(root / name, seed, start)
    return {name: root / name for name in PRESETS}


@pytest.fixture(scope="session")
def dev(datasets) -> Path:
    return datasets["dev"]


@pytest.fixture(scope="session")
def case(dev) -> Case:
    return Case.load(dev / "events.jsonl")
