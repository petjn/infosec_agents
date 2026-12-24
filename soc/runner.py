"""Executa o agente blue team pelo Claude Code, com o login do próprio usuário."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path

from soc.case import REPO

DEFAULT_MODEL = "claude-opus-5-6"
PROMPT = Path(__file__).with_name("prompt.md")
TASK = "Investigue o caso atual e entregue o relatório com submit_report."


class AgentError(RuntimeError):
    pass


def create_run(events: Path) -> Path:
    base = REPO / "runs" / f"{datetime.now():%Y%m%d-%H%M%S}-{events.resolve().parent.name}"
    run_dir, suffix = base, 1
    while run_dir.exists():
        suffix += 1
        run_dir = base.with_name(f"{base.name}-{suffix}")
    run_dir.mkdir(parents=True)
    config = {"mcpServers": {"soc": {
        "command": sys.executable,
        "args": ["-m", "soc.mcp_server", "--events", str(events.resolve()),
                 "--run-dir", str(run_dir)],
        "env": {"PYTHONPATH": str(REPO), "PYTHONUTF8": "1"},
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
        # O agente só tem as ferramentas do servidor soc: sem terminal, arquivos ou web.
        "--restricted", "--tools", "", "--strict-mcp-config",
        "--mcp-config", str(run_dir / "mcp.json"),
        "--allowedTools", "mcp__soc__*", "--permission-mode", "dontAsk",
        "--no-session-persistence",
    ]


def login_env() -> dict[str, str]:
    """Sem chave de API no ambiente, o Claude Code usa o login da assinatura."""
    blocked = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
    return {k: v for k, v in os.environ.items() if k not in blocked}


def investigate(events: Path, model: str = DEFAULT_MODEL, timeout: int = 3600) -> Path:
    run_dir = create_run(events)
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
    if not (run_dir / "report.json").exists():
        raise AgentError(f"o agente terminou sem relatório. {final}\nDetalhes em {run_dir}")
    return run_dir


def _show_progress(line: str) -> str:
    """Mostra as ferramentas usadas; devolve o texto final quando ele chega."""
    try:
        message = json.loads(line)
    except json.JSONDecodeError:
        print(line.rstrip(), file=sys.stderr)
        return line.strip()
    if message.get("type") == "assistant":
        for block in message["message"]["content"]:
            if block.get("type") == "tool_use":
                arguments = json.dumps(block["input"], ensure_ascii=False)
                print(f"  {block['name'].removeprefix('mcp__soc__')} {arguments[:110]}", flush=True)
    return str(message.get("result", "")) if message.get("type") == "result" else ""
