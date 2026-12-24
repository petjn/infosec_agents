"""
Laboratório ao vivo em processo, sem Docker — para o round determinístico,
os testes e a CI.

Sobe o coletor (um `HTTPServer`) e o site da Finx Pay (via `werkzeug`) em
portas efêmeras de 127.0.0.1, liga um ao outro e devolve a URL do alvo e o
caminho do log ao vivo. É o mesmo código de `lab/web` e `lab/collector` que o
Docker usa; só a forma de subir muda.

Em produção o site fica atrás do nginx, que sobrescreve `X-Real-IP`. Aqui, de
propósito, o site roda em modo de laboratório (`TRUST_PROXY=1`) para que o red
possa modelar ataques vindos de várias origens. Nada disso é exposto fora de
127.0.0.1.
"""
from __future__ import annotations

import importlib.util
import os
import threading
from contextlib import contextmanager
from http.server import HTTPServer
from pathlib import Path
from typing import Iterator
from wsgiref.types import WSGIApplication

from werkzeug.serving import make_server

from soc.case import REPO

COLLECTOR_TOKEN = "token-do-round-local"
# No laboratório, o red "já tem" a chave de parceiro vazada; o round a fixa para
# que o cenário de abuso de chave seja reproduzível.
PARTNER_KEY = "pk-laboratorio-conciliadora"


def _load(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@contextmanager
def live_lab(log_path: Path) -> Iterator[str]:
    """Sobe site e coletor; devolve a URL do alvo. Para tudo ao sair."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("", encoding="utf-8")

    collector = _load("lab/collector/collector.py", "finx_collector_live")
    collector.LOG_PATH = log_path
    collector.TOKEN = COLLECTOR_TOKEN
    collector_server = HTTPServer(("127.0.0.1", 0), collector.Handler)
    collector_url = f"http://127.0.0.1:{collector_server.server_port}/events"

    web = _load("lab/web/app.py", "finx_web_live")
    web.COLLECTOR_URL = collector_url
    web.COLLECTOR_TOKEN = COLLECTOR_TOKEN
    web.TRUST_PROXY = True
    os.environ["PARTNER_API_KEY"] = PARTNER_KEY
    app = web.create_app()
    # Carregado via importlib, o Flask não acha a pasta de templates pelo nome
    # do módulo; aponta para a pasta real do site.
    from jinja2 import FileSystemLoader

    app.jinja_loader = FileSystemLoader(str(REPO / "lab/web/templates"))
    app.static_folder = str(REPO / "lab/web/static")
    served: WSGIApplication = app
    web_server = make_server("127.0.0.1", 0, served, threaded=False)
    base_url = f"http://127.0.0.1:{web_server.server_port}"

    threads = [threading.Thread(target=s.serve_forever, daemon=True)
               for s in (collector_server, web_server)]
    for thread in threads:
        thread.start()
    try:
        yield base_url
    finally:
        for server in (web_server, collector_server):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)
