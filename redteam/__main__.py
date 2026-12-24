"""Linha de comando: python -m redteam <comando>."""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from redteam import round as rnd
from redteam.playbook import OBJECTIVES, Lab, Outcome
from redteam.scorer import round_markdown, score_round
from soc.case import RULES_DIR
from soc.events import load_events
from soc.sigma import RuleSet


def cmd_round(args: argparse.Namespace) -> None:
    out_dir = args.out or rnd.new_run_dir()
    print(f"Round em {out_dir} (semente {args.seed})"
          + (", com o agente blue team" if args.with_agent else ""))
    report = rnd.scripted_round(out_dir, args.seed, args.with_agent, args.model)
    print()
    print(round_markdown(report.results, args.with_agent))
    print(f"\nPlacar e eventos em {out_dir}")


def cmd_attack(args: argparse.Namespace) -> None:
    out_dir = args.out or rnd.new_run_dir()
    objectives = rnd.attack(Lab(args.target, args.partner_key), args.seed, out_dir)
    for objective, outcome in objectives:
        print(f"{objective.id} alcançado={outcome.achieved!s:5} ({outcome.requests} req) "
              f"{outcome.detail}")
    print(f"\nTrace em {out_dir / 'red_trace.json'}. "
          f"Pontue com: python -m redteam score {out_dir}")


def cmd_operate(args: argparse.Namespace) -> None:
    from redteam import runner

    print(f"Agente red team contra {args.target} com {args.model}")
    run_dir = runner.operate(args.target, args.partner_key, args.model, args.timeout)
    print(f"\nRelatório: {run_dir / 'red_report.md'}")


def cmd_score(args: argparse.Namespace) -> None:
    """Pontua um trace de agente (trace.jsonl) contra o log ao vivo."""
    events = load_events(args.run / "events.jsonl")
    alerts = RuleSet.from_dir(RULES_DIR).run(events)
    by_objective: dict[str, list] = defaultdict(list)
    for line in (args.run / "trace.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            entry = json.loads(line)
            if entry.get("objective_id") and "ts" in entry:
                by_objective[entry["objective_id"]].append(entry)
    claims = _claims(args.run)
    pairs = [(o, Outcome(claims.get(o.id, bool(by_objective.get(o.id))),
                         "(agente)", by_objective.get(o.id, []))) for o in OBJECTIVES]
    results = score_round(pairs, events, alerts)
    text = round_markdown(results)
    (args.run / "score.md").write_text(text, encoding="utf-8")
    print(text)


def _claims(run: Path) -> dict[str, bool]:
    report = run / "red_report.json"
    if not report.exists():
        return {}
    data = json.loads(report.read_text(encoding="utf-8"))
    return {c["objective_id"]: c["achieved"] for c in data.get("objectives", [])}


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m redteam")
    commands = parser.add_subparsers(required=True)

    p = commands.add_parser("round", help="round determinístico red × blue (sem modelo)")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--with-agent", action="store_true", help="também roda o agente blue team")
    p.add_argument("--model", default="claude-opus-5-6")
    p.add_argument("--out", type=Path)
    p.set_defaults(run_command=cmd_round)

    p = commands.add_parser("attack", help="ataca um alvo já no ar (ex.: o lab com Docker)")
    p.add_argument("--target", required=True, help="URL do alvo, ex.: http://127.0.0.1:8080")
    p.add_argument("--partner-key", default="")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--out", type=Path)
    p.set_defaults(run_command=cmd_attack)

    p = commands.add_parser("operate", help="roda o agente red team pelo Claude Code")
    p.add_argument("--target", required=True)
    p.add_argument("--partner-key", default="")
    p.add_argument("--model", default="claude-opus-5-6")
    p.add_argument("--timeout", type=int, default=1800)
    p.set_defaults(run_command=cmd_operate)

    p = commands.add_parser("score", help="pontua um trace de agente contra o log ao vivo")
    p.add_argument("run", type=Path, help="pasta do round/operação")
    p.set_defaults(run_command=cmd_score)

    args = parser.parse_args()
    try:
        args.run_command(args)
    except (OSError, ValueError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
