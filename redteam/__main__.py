"""Linha de comando: python -m redteam <comando>."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from redteam import round as rnd
from redteam.playbook import Lab
from redteam.referee import judge
from redteam.runner import AgentError
from redteam.scorer import round_markdown, score_round
from soc.case import REPO, RULES_DIR
from soc.events import load_events
from soc.runner import AgentError as BlueAgentError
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
    print(f"\nTrace em {out_dir / 'red_trace.json'}")


def cmd_operate(args: argparse.Namespace) -> None:
    from redteam import runner

    print(f"Agente red team contra {args.target} com {args.model}")
    run_dir = runner.operate(args.target, args.partner_key, args.model, args.timeout)
    print(f"\nRelatório: {run_dir / 'red_report.md'}")


def cmd_duel(args: argparse.Namespace) -> None:
    from redteam.duel import duel, rematch

    out_dir = args.out or rnd.new_run_dir()
    print(f"Rodada com modelo nos dois lados ({args.model}), em {out_dir}")
    text = (rematch(args.reuse, out_dir, args.model) if args.reuse
            else duel(out_dir, args.model, args.seed))
    print("\n" + text)
    print(f"Placar e eventos em {out_dir}")


def cmd_rescore(args: argparse.Namespace) -> None:
    from redteam.duel import rescore

    for run in args.runs:
        print(rescore(run))


def cmd_score(args: argparse.Namespace) -> None:
    """Pontua a operação de um agente red (trace.jsonl) contra o log ao vivo."""
    from redteam.duel import read_trace

    events = load_events(args.events)
    alerts = RuleSet.from_dir(RULES_DIR).run(events)
    text = round_markdown(score_round(judge(read_trace(args.run), events), events, alerts))
    (args.run / "score.md").write_text(text, encoding="utf-8")
    print(text)


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m redteam")
    commands = parser.add_subparsers(required=True)

    p = commands.add_parser("round", help="round determinístico red × blue (sem modelo)")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--with-agent", action="store_true", help="blue com modelo; o red segue o roteiro")
    p.add_argument("--model", default="claude-opus-5-6")
    p.add_argument("--out", type=Path)
    p.set_defaults(run_command=cmd_round)

    p = commands.add_parser("duel", help="red e blue dirigidos por modelo, pelo Claude Code")
    p.add_argument("--seed", type=int, default=1, help="semente do tráfego legítimo")
    p.add_argument("--model", default="claude-opus-5-6")
    p.add_argument("--out", type=Path)
    p.add_argument("--reuse", type=Path, help="repete só o blue no log desta rodada")
    p.set_defaults(run_command=cmd_duel)

    p = commands.add_parser("rescore", help="pontua de novo rodadas salvas, sem modelo")
    p.add_argument("runs", type=Path, nargs="+")
    p.set_defaults(run_command=cmd_rescore)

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
    p.add_argument("--timeout", type=int, default=3600)
    p.set_defaults(run_command=cmd_operate)

    p = commands.add_parser("score", help="pontua um trace de agente contra o log ao vivo")
    p.add_argument("run", type=Path, help="pasta da operação")
    p.add_argument("--events", type=Path, default=REPO / "data/live/events.jsonl")
    p.set_defaults(run_command=cmd_score)

    args = parser.parse_args()
    try:
        args.run_command(args)
    except (OSError, ValueError, AgentError, BlueAgentError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
