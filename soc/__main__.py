"""Linha de comando: python -m soc <comando>."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from soc import generator, runner, scorer
from soc.case import REPO, RULES_DIR
from soc.events import LOCAL_TZ, load_events
from soc.sigma import RuleSet

DATASETS = REPO / "datasets"


def cmd_generate(args: argparse.Namespace) -> None:
    if args.seed is None:
        targets = [(DATASETS / name, *preset) for name, preset in generator.PRESETS.items()]
    else:
        start = datetime.fromisoformat(args.start).replace(tzinfo=LOCAL_TZ)
        targets = [(DATASETS / args.name, args.seed, start)]
    for path, seed, start in targets:
        info = generator.generate(path, seed, start, incidents=not args.clean)
        print(f"{path}: {info['events']} eventos, {info['incidents']} incidentes, "
              f"{info['lookalikes']} situações benignas parecidas")


def cmd_alerts(args: argparse.Namespace) -> None:
    for alert in RuleSet.from_dir(RULES_DIR).run(load_events(args.events)):
        group = " ".join(f"{k}={v}" for k, v in alert.group.items())
        print(f"{alert.alert_id} {alert.first_ts} [{alert.level}] {alert.rule_title} "
              f"({len(alert.event_ids)} eventos) {group}")


def cmd_baseline(args: argparse.Namespace) -> None:
    alerts = RuleSet.from_dir(RULES_DIR).run(load_events(args.dataset / "events.jsonl"))
    score = scorer.score_alerts(alerts, scorer.load_labels(args.dataset))
    print(scorer.rules_markdown(args.dataset.name, score))


def cmd_investigate(args: argparse.Namespace) -> None:
    print(f"Investigando {args.events} com {args.model}")
    run_dir = runner.investigate(args.events, args.model, args.timeout)
    print(f"\nRelatório: {run_dir / 'report.md'}")


def cmd_score(args: argparse.Namespace) -> None:
    result = scorer.score_run(args.run, args.dataset, args.holdout)
    text = scorer.run_markdown(result)
    (args.run / "score.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (args.run / "score.md").write_text(text, encoding="utf-8")
    print(text)


def cmd_promote(args: argparse.Namespace) -> None:
    text = args.rule.read_text(encoding="utf-8")
    target = RULES_DIR / args.rule.name
    if target.exists():
        raise ValueError(f"já existe uma regra ativa com este nome: {target}")
    RuleSet.from_yaml(*(p.read_text(encoding="utf-8") for p in RULES_DIR.glob("*.yml")), text)
    print(text)
    if input("Ativar esta regra? [s/N] ").strip().lower() != "s":
        print("Nada mudou.")
        return
    target.write_text(text, encoding="utf-8")
    print(f"Regra ativa: {target}")


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m soc")
    commands = parser.add_subparsers(required=True)

    p = commands.add_parser("generate", help="gera os datasets sintéticos")
    p.add_argument("--seed", type=int, help="gera um dataset avulso com esta semente")
    p.add_argument("--name", default="custom")
    p.add_argument("--start", default="2026-11-16", help="primeiro dia (AAAA-MM-DD)")
    p.add_argument("--clean", action="store_true", help="só tráfego benigno")
    p.set_defaults(run_command=cmd_generate)

    p = commands.add_parser("alerts", help="lista os alertas das regras ativas")
    p.add_argument("--events", type=Path, default=DATASETS / "dev" / "events.jsonl")
    p.set_defaults(run_command=cmd_alerts)

    p = commands.add_parser("baseline", help="mede as regras sem o agente")
    p.add_argument("--dataset", type=Path, default=DATASETS / "dev")
    p.set_defaults(run_command=cmd_baseline)

    p = commands.add_parser("investigate", help="roda o agente blue team")
    p.add_argument("--events", type=Path, default=DATASETS / "dev" / "events.jsonl")
    p.add_argument("--model", default=runner.DEFAULT_MODEL)
    p.add_argument("--timeout", type=int, default=3600, help="limite em segundos")
    p.set_defaults(run_command=cmd_investigate)

    p = commands.add_parser("score", help="compara o relatório com o gabarito")
    p.add_argument("run", type=Path, help="pasta em runs/")
    p.add_argument("--dataset", type=Path, default=DATASETS / "dev")
    p.add_argument("--holdout", type=Path, default=DATASETS / "holdout")
    p.set_defaults(run_command=cmd_score)

    p = commands.add_parser("promote", help="ativa uma regra proposta, após revisão")
    p.add_argument("rule", type=Path)
    p.set_defaults(run_command=cmd_promote)

    args = parser.parse_args()
    try:
        args.run_command(args)
    except (OSError, ValueError, runner.AgentError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
