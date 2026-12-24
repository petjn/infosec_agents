"""
Coletor do log central: recebe eventos por HTTP e grava em JSON Lines.

Roda separado da aplicação para que ela só consiga acrescentar eventos, nunca
apagar ou reescrever os que já foram enviados.
"""
from __future__ import annotations

import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

LOG_PATH = Path(os.environ.get("LOG_PATH", "data/live/events.jsonl"))
TOKEN = os.environ.get("COLLECTOR_TOKEN", "")
MAX_BYTES = 16_384
REQUIRED = {"event_id", "ts", "event"}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        self._reply(self._store())

    def _store(self) -> int:
        expected = f"Bearer {TOKEN}".encode()
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), expected):
            return 401
        length = self.headers.get("Content-Length", "")
        if self.path != "/events" or not length.isdigit():
            return 400
        if int(length) > MAX_BYTES:
            return 413
        try:
            event = json.loads(self.rfile.read(int(length)))
        except ValueError:
            return 400
        if not isinstance(event, dict) or not REQUIRED <= event.keys():
            return 400
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        return 204

    def _reply(self, status: int) -> None:
        self.send_response(status)
        self.end_headers()

    def log_message(self, *_args: object) -> None:
        """Silencia o log padrão, que repetiria cada evento no terminal."""


if __name__ == "__main__":
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    HTTPServer((os.environ.get("HOST", "127.0.0.1"), 9000), Handler).serve_forever()
