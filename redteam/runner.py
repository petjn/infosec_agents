"""Executa o agente red team pelo Claude Code, com o login do próprio usuário.

Mesmo modelo do runner do blue team: sem chave de API (usa o login da
assinatura), sem ferramentas nativas (terminal, arquivos, web) — só o servidor
MCP `red`, cuja única saída para o mundo é o `lab_request` preso ao alvo.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path

from redteam.round import RUNS

DEFAULT_MODEL = "claude-opus-5-6"
PROMPT = Path(__file__).with_name("prompt.md")
TASK = ("Execute a operação de red team contra o alvo do laboratório. Comece por "
        "get_briefing, persiga cada objetivo e entregue o relatório com submit_report.")


class AgentError(RuntimeError):
    pass


def create_run(target: str, partner_key: str) -> Path:
    run_dir = RUNS / f"{datetime.now():%Y%m%d-%H%M%S}-agent"
    suffix = 1
    while run_dir.exists():
        suffix += 1
        run_dir = run_dir.with_name(f"{run_dir.name}-{suffix}")
    run_dir.mkdir(parents=True)
    config = {"mcpServers": {"red": {
        "command": sys.executable,
        "args": ["-m", "redteam.mcp_server", "--target", target,
                 "--partner-key", partner_key, "--run-dir", str(run_dir.resolve())],
        "env": {"PYTHONPATH": str(Path(__file__).resolve().parent.parent), "PYTHONUTF8": "1"},
    }}}
    (run_dir / "mcp.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    return run_dir


def command(run_dir: Path, model: str) -> list[str]:
    claude = shutil.which("claude")
    if not claude:
        raise AgentError("Claude Code não encontrado. Instale e faça login com `claude`.")
    return [
        claude, "--print", "--output-format", "stream-json", "--verbose",
        "--model", model, "--system-prompt-file", str(PROMPT),
        # O agente só tem as ferramentas do servidor red: sem terminal, arquivos ou web.
        "--restricted", "--tools", "", "--strict-mcp-config",
        "--mcp-config", str(run_dir / "mcp.json"),
        "--allowedTools", "mcp__red__*", "--permission-mode", "dontAsk",
        "--no-session-persistence",
    ]


def login_env() -> dict[str, str]:
    """Sem chave de API no ambiente, o Claude Code usa o login da assinatura."""
    blocked = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
    return {k: v for k, v in os.environ.items() if k not in blocked}


def operate(target: str, partner_key: str = "", model: str = DEFAULT_MODEL,
            timeout: int = 3600) -> Path:
    run_dir = create_run(target, partner_key)
    process = subprocess.Popen(
        command(run_dir, model), cwd=run_dir, env=login_env(), text=True, encoding="utf-8",
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    timer = threading.Timer(timeout, process.kill)
    timer.start()
    final = ""
    try:
        process.stdin.write(TASK)
        process.stdin.close()
        with open(run_dir / "transcript.jsonl", "w", encoding="utf-8") as transcript:
            for line in process.stdout:
                transcript.write(line)
                final = _show_progress(line) or final
        process.wait()
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
    if not (run_dir / "red_report.json").exists():
        # O placar usa o registro das requisições; sem relatório ele ainda vale.
        if not (run_dir / "trace.jsonl").exists():
            raise AgentError(f"o agente não atacou nada. {final}\nDetalhes em {run_dir}")
        print(f"Aviso: o red terminou sem relatório. {final}", file=sys.stderr)
    return run_dir


def _show_progress(line: str) -> str:
    try:
        message = json.loads(line)
    except json.JSONDecodeError:
        print(line.rstrip(), file=sys.stderr)
        return line.strip()
    if message.get("type") == "assistant":
        for block in message["message"]["content"]:
            if block.get("type") == "tool_use":
                arguments = json.dumps(block["input"], ensure_ascii=False)
                print(f"  {block['name'].removeprefix('mcp__red__')} {arguments[:110]}", flush=True)
    return str(message.get("result", "")) if message.get("type") == "result" else ""
