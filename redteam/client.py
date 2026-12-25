"""
Cliente HTTP do red team — a única forma de o agente tocar o laboratório.

Controle de isolamento (o ponto central do portfólio):
    O cliente só aceita requisições para o alvo do laboratório (`base_url`).
    Qualquer outro esquema, host ou porta é recusado com `IsolationError`
    antes de a requisição sair. Mesmo que o modelo "tente" acessar um host
    real, a ferramenta não deixa. No laboratório com Docker, a rede `interna`
    sem saída para a internet é a segunda camada.

O cliente nunca passa pelo proxy de saída do ambiente: o alvo é sempre
127.0.0.1, e um proxy só atrapalharia. Guardamos um registro de cada
requisição (`request_log`) para o relatório e o placar.
"""
from __future__ import annotations

import http.cookiejar
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


# Neutro de propósito: um nome como "red-agent" entregaria a resposta ao blue.
DEFAULT_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0"


class IsolationError(RuntimeError):
    """Levantada quando uma requisição tenta sair do alvo do laboratório."""


@dataclass
class Response:
    status: int | None
    body: str
    headers: dict[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except (json.JSONDecodeError, ValueError):
            return None


@dataclass
class LabClient:
    """Cliente HTTP preso ao alvo do laboratório. Não alcança nada além dele.

    `source_ip` modela a infraestrutura do atacante: no laboratório ele vai no
    cabeçalho `X-Real-IP`, para reproduzir ataques vindos de muitas origens
    (spraying, stuffing). O serviço só confia nesse cabeçalho quando está em
    modo de laboratório (`TRUST_PROXY=1`); atrás do nginx de produção ele é
    sobrescrito, exatamente para o cliente não escolher o IP registrado.
    """

    base_url: str
    timeout: float = 10.0
    source_ip: str | None = None
    user_agent: str = DEFAULT_AGENT
    request_log: list[dict[str, Any]] = field(default_factory=list)
    _cookies: http.cookiejar.CookieJar = field(default_factory=http.cookiejar.CookieJar)

    def __post_init__(self) -> None:
        parsed = urllib.parse.urlparse(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise IsolationError(f"alvo inválido: {self.base_url!r}")
        self._target = (parsed.scheme, parsed.hostname, parsed.port)
        # Sem proxy e sem redirecionamentos: o alvo é local e o red não deve
        # ser levado a seguir um Location para fora do laboratório.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self._cookies),
            _NoRedirect(),
        )

    def _check(self, path: str) -> str:
        full = urllib.parse.urljoin(self.base_url.rstrip("/") + "/", path.lstrip("/"))
        got = urllib.parse.urlparse(full)
        if (got.scheme, got.hostname, got.port) != self._target:
            raise IsolationError(
                f"bloqueado: a ferramenta só acessa {self.base_url}, não {full}")
        return full

    def request(self, method: str, path: str, *, params: dict | None = None,
                json_body: Any = None, headers: dict | None = None) -> Response:
        url = self._check(path)
        if params:
            url += "?" + urllib.parse.urlencode(params)
        sent = {"User-Agent": self.user_agent}
        if self.source_ip:
            sent["X-Real-IP"] = self.source_ip
        if headers:
            sent.update(headers)
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            sent["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method.upper(), headers=sent)
        entry: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "method": method.upper(), "path": path, "source_ip": self.source_ip}
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                response = Response(resp.status, resp.read().decode("utf-8", "replace"),
                                    dict(resp.headers))
        except urllib.error.HTTPError as exc:
            response = Response(exc.code, exc.read().decode("utf-8", "replace"),
                                dict(exc.headers))
        except urllib.error.URLError as exc:
            response = Response(None, f"erro de conexão: {exc.reason}")
        entry["status"] = response.status
        self.request_log.append(entry)
        return response

    def get(self, path: str, params: dict | None = None, **kw: Any) -> Response:
        return self.request("GET", path, params=params, **kw)

    def post(self, path: str, json_body: Any = None, **kw: Any) -> Response:
        return self.request("POST", path, json_body=json_body, **kw)

    def clear_session(self) -> None:
        """Esquece os cookies: começa como um cliente anônimo de novo."""
        self._cookies.clear()

    def steal_session_from(self, other: "LabClient") -> None:
        """Copia os cookies de outro cliente — modela um cookie de sessão
        capturado e reusado a partir desta origem."""
        for cookie in other._cookies:
            self._cookies.set_cookie(cookie)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kw: Any) -> None:
        return None
