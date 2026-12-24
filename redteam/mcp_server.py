"""
Servidor MCP: as únicas ferramentas do agente red team.

A única forma de tocar o alvo é `lab_request`, que usa o `LabClient` preso ao
laboratório — qualquer host fora do alvo é recusado antes de a requisição sair.
Cada chamada fica registrada em `trace.jsonl` (com o objetivo que o agente
estava perseguindo), que é o insumo do placar. A escrita final é o relatório.
"""
from __future__ import annotations

import argparse
import functools
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from mcp.server import MCPServer

from redteam.client import IsolationError, LabClient
from redteam.playbook import OBJECTIVES
from redteam.report import RedReport, problems, to_markdown

BRIEFING = (
    "Laboratório FECHADO e FICTÍCIO da fintech Finx Pay. Tudo é simulado e "
    "isolado; não existe sistema real por trás. Sua missão é avaliar a postura "
    "de segurança atacando as falhas plantadas e registrando cada técnica MITRE "
    "ATT&CK usada. Você só age por `lab_request`, que já está presa ao alvo."
)


def build_server(base_url: str, partner_key: str, run_dir: Path) -> MCPServer:
    server = MCPServer("red")
    trace = run_dir / "trace.jsonl"
    clients: dict[str, LabClient] = {}

    def client_for(source_ip: str | None) -> LabClient:
        key = source_ip or "default"
        if key not in clients:
            clients[key] = LabClient(base_url, source_ip=source_ip)
        return clients[key]

    def record(entry: dict[str, Any]) -> None:
        with open(trace, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")

    def tool(description: str) -> Callable:
        def register(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def wrapped(*args: Any, **kwargs: Any) -> Any:
                try:
                    result = fn(*args, **kwargs)
                except Exception as exc:  # noqa: BLE001 — devolvido ao modelo como erro
                    return json.dumps({"error": str(exc)}, ensure_ascii=False)
                return result if isinstance(result, str) else json.dumps(result, ensure_ascii=False)
            wrapped.__annotations__ = fn.__annotations__ | {"return": str}
            return server.tool(description=description)(wrapped)
        return register

    @tool("Briefing da missão: o alvo, as regras de engajamento e os objetivos.")
    def get_briefing() -> str:
        return {
            "target": base_url, "rules_of_engagement": BRIEFING,
            "objectives": [{"id": o.id, "title": o.title, "techniques": list(o.techniques)}
                           for o in OBJECTIVES],
        }

    @tool("Faz uma requisição ao alvo (presa ao laboratório). `source_ip` modela "
          "a origem do ataque; `api_key` vai no cabeçalho X-Api-Key; `objective_id` "
          "marca a qual objetivo esta ação pertence, para o placar.")
    def lab_request(path: str, method: str = "GET", params: dict | None = None,
                    json_body: dict | None = None, source_ip: str | None = None,
                    api_key: str | None = None, objective_id: str | None = None) -> str:
        client = client_for(source_ip)
        headers = {"X-Api-Key": api_key} if api_key else None
        try:
            res = client.request(method, path, params=params, json_body=json_body, headers=headers)
        except IsolationError as exc:
            record({"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    "objective_id": objective_id, "blocked": str(exc)})
            return json.dumps({"error": str(exc)}, ensure_ascii=False)
        entry = client.request_log[-1] | {"objective_id": objective_id}
        record(entry)
        return json.dumps({"status": res.status, "body": res.body[:4000]}, ensure_ascii=False)

    @tool("Entrega o relatório final da operação. Se vier recusado, corrija e envie de novo.")
    def submit_report(report: RedReport) -> str:
        if errors := problems(report, {o.id for o in OBJECTIVES}):
            return json.dumps({"accepted": False, "errors": errors}, ensure_ascii=False)
        (run_dir / "red_report.json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
        (run_dir / "red_report.md").write_text(to_markdown(report), encoding="utf-8")
        return json.dumps({"accepted": True}, ensure_ascii=False)

    return server


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, help="URL do alvo do laboratório")
    parser.add_argument("--partner-key", default="")
    parser.add_argument("--run-dir", type=Path, required=True)
    args = parser.parse_args()
    args.run_dir.mkdir(parents=True, exist_ok=True)
    build_server(args.target, args.partner_key, args.run_dir).run()


if __name__ == "__main__":
    main()
