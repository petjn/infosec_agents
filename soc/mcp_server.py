"""
Servidor MCP: as únicas ferramentas do agente blue team.

Somente leitura sobre o caso; a única escrita é o relatório, dentro da pasta da
execução. O gabarito não é aberto aqui, então o agente não tem como vê-lo.
Cada chamada fica registrada em tool_calls.jsonl.
"""
from __future__ import annotations

import argparse
import functools
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from mcp.server import MCPServer

from soc.case import Case
from soc.report import Report, problems, to_markdown, uncited_activity

FILTER_HELP = (
    "`where` usa a sintaxe de seleção do Sigma: {\"event\": \"login_failed\"}, "
    "{\"status\": [401, 403]}, {\"user|startswith\": \"suporte.\"}, "
    "{\"src_ip|cidr\": \"10.20.0.0/24\"}, {\"ticket|exists\": false}. "
    "Modificadores: contains, startswith, endswith, re, cidr, exists, gt, gte, lt, lte, all."
)


def build_server(case: Case, run_dir: Path) -> MCPServer:
    server = MCPServer("soc")
    audit = run_dir / "tool_calls.jsonl"
    reviewed = False

    def record(name: str, arguments: dict[str, Any], error: str | None) -> None:
        entry = {"ts": datetime.now(timezone.utc).isoformat(), "tool": name,
                 "arguments": arguments, "error": error}
        with open(audit, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")

    def tool(description: str) -> Callable:
        def register(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def wrapped(*args: Any, **kwargs: Any) -> Any:
                try:
                    result = fn(*args, **kwargs)
                except Exception as exc:
                    record(fn.__name__, kwargs, str(exc))
                    # Erro como resultado: o modelo lê a causa e corrige a chamada.
                    return json.dumps({"error": str(exc)}, ensure_ascii=False)
                record(fn.__name__, kwargs, None)
                return result if isinstance(result, str) else json.dumps(result, ensure_ascii=False)
            wrapped.__annotations__ = fn.__annotations__ | {"return": str}
            return server.tool(description=description)(wrapped)
        return register

    @tool("Resumo do log: período, tipos de evento, campos, regras e arquivos de código.")
    def get_overview() -> str:
        return case.overview()

    @tool("Contexto da empresa: parceiros, mudanças aprovadas, delegações e horários.")
    def get_context() -> str:
        return case.context or "Nenhum contexto cadastrado para este log."

    @tool("Lista todos os alertas gerados pelas regras atuais.")
    def list_alerts() -> str:
        return case.alert_summaries()

    @tool("Detalha um alerta, com eventos do começo e do fim.")
    def get_alert(alert_id: str) -> str:
        return case.alert(alert_id)

    @tool("Busca eventos em ordem cronológica (no máximo 50 por chamada; use offset). " + FILTER_HELP)
    def query_events(where: dict[str, Any] | None = None, start: str | None = None,
                     end: str | None = None, offset: int = 0, limit: int = 20) -> str:
        return case.query(where, start, end, offset, limit)

    @tool("Conta eventos por grupo. `distinct` conta valores diferentes por campo e o primeiro "
          "ordena o resultado, por exemplo group_by=[session_id], distinct=[country]. " + FILTER_HELP)
    def aggregate(group_by: list[str], where: dict[str, Any] | None = None,
                  start: str | None = None, end: str | None = None,
                  distinct: list[str] | None = None, top: int = 20) -> str:
        return case.aggregate(group_by, where, start, end, distinct, top)

    @tool("Mostra o YAML de uma regra ativa.")
    def get_rule(filename: str) -> str:
        if filename not in case.rule_texts:
            raise ValueError(f"regra inexistente; opções: {', '.join(case.rule_texts)}")
        return case.rule_texts[filename]

    @tool("Testa uma regra Sigma nova no log, sem ativá-la, e mostra o que ela alertaria.")
    def test_rule(yaml: str) -> str:
        return case.test_rule(yaml)

    @tool("Lê um dos arquivos de código listados em get_overview.")
    def read_source(path: str) -> str:
        return case.read_source(path)

    @tool("Entrega o relatório final. Se houver erros, corrija e envie de novo. A primeira "
          "entrega sem erros pode devolver atividade relacionada que você não citou.")
    def submit_report(report: Report) -> str:
        nonlocal reviewed
        if errors := problems(report, case):
            return {"accepted": False, "errors": errors}
        if not reviewed and (activity := uncited_activity(report, case)):
            reviewed = True
            return {"accepted": False, "uncited_activity": activity,
                    "next": "Estes eventos dividem usuário, sessão, chave ou IP com suas evidências "
                            "e não foram citados. Podem ser legítimos. Confira-os, ajuste o que "
                            "for preciso e envie de novo."}
        (run_dir / "report.json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
        (run_dir / "report.md").write_text(to_markdown(report, case), encoding="utf-8")
        rules_dir = run_dir / "proposed_rules"
        rules_dir.mkdir(exist_ok=True)
        for old in rules_dir.glob("*.yml"):
            old.unlink()
        for rule in report.proposed_rules:
            (rules_dir / rule.filename).write_text(rule.yaml.rstrip() + "\n", encoding="utf-8")
        return {"accepted": True}

    return server


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--run-dir", type=Path, required=True)
    args = parser.parse_args()
    build_server(Case.load(args.events), args.run_dir).run()


if __name__ == "__main__":
    main()
