"""
Finx Pay: site e API de uma fintech fictícia, só para o laboratório local.

Os dados são inventados e ficam em memória. Cada ação gera um evento no log
central, no mesmo formato do dataset sintético. Não use este código em produção.
"""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from flask import Flask, Response, abort, g, jsonify, render_template, request
from werkzeug.security import check_password_hash, generate_password_hash

LOCAL_TZ = timezone(timedelta(hours=-3))
COLLECTOR_URL = os.environ.get("COLLECTOR_URL", "http://127.0.0.1:9000/events")
COLLECTOR_TOKEN = os.environ.get("COLLECTOR_TOKEN", "")
TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"
DEMO_PASSWORD = "lab-finx-2026"

SCHEMA = """
CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT, role TEXT, account_id INTEGER);
CREATE TABLE accounts (id INTEGER PRIMARY KEY, owner TEXT, balance_cents INTEGER);
CREATE TABLE transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER,
                           description TEXT, amount_cents INTEGER);
CREATE TABLE pix_keys (account_id INTEGER, pix_key TEXT);
CREATE TABLE sessions (token TEXT PRIMARY KEY, public_id TEXT, username TEXT);
"""
PEOPLE = (("ana.souza", "Ana Souza", 1001, 1_532_099), ("bruno.lima", "Bruno Lima", 1002, 884_120),
          ("carla.dias", "Carla Dias", 1003, 245_050))
# Mais clientes, com ids em sequência, para que uma enumeração de contas de
# terceiros tenha alvos de verdade. Os três acima mantêm os dados dos exemplos
# do README; estes completam a base. Senha igual: é um laboratório.
PEOPLE += tuple((f"{name.split()[0].lower()}.{name.split()[1].lower()}", name, 1004 + i,
                 500_000 + i * 37_111) for i, name in enumerate(n.strip() for n in
                 "Diego Prado,Elisa Nunes,Fabio Gomes,Gabriela Dias,Heitor Lima,Iris Moraes,"
                 "Joao Klein,Karina Alves,Lucas Barros,Marina Esteves,Nelson Cardoso,Olivia Ramos,"
                 "Paulo Ferreira,Quezia Henriques,Rafael Ibarra,Sofia Oliveira,Tiago Almeida,"
                 "Bianca Rocha,Caio Mendes,Daniela Freitas".split(",")))
STATEMENT = (("Pix recebido", 25_000), ("Energia elétrica", -18_990), ("Mercado", -31_275),
             ("Aluguel -- junho", -180_000), ("Estorno de compra", 7_899))


def create_database() -> sqlite3.Connection:
    # Uma conexão em memória: reiniciar o serviço devolve o estado inicial.
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    password = generate_password_hash(DEMO_PASSWORD)
    for username, owner, account_id, balance in PEOPLE:
        db.execute("INSERT INTO users VALUES (?, ?, 'customer', ?)", (username, password, account_id))
        db.execute("INSERT INTO accounts VALUES (?, ?, ?)", (account_id, owner, balance))
        db.executemany("INSERT INTO transactions (account_id, description, amount_cents) VALUES (?, ?, ?)",
                       [(account_id, *row) for row in STATEMENT])
    db.execute("INSERT INTO users VALUES ('suporte.iris', ?, 'support', NULL)", (password,))
    db.commit()
    return db


def send_event(event: dict[str, Any]) -> None:
    """Envia ao coletor. Falha de log aparece no stderr, mas não derruba o serviço."""
    payload = json.dumps(event, ensure_ascii=False).encode()
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {COLLECTOR_TOKEN}"}
    try:
        with urllib.request.urlopen(
                urllib.request.Request(COLLECTOR_URL, payload, headers), timeout=2):
            pass
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"evento não entregue ao coletor: {exc}", file=sys.stderr)


def log_event(event: str, service: str, status: int, **fields: Any) -> None:
    now = datetime.now(timezone.utc)
    record = {
        "event_id": f"ev-{uuid.uuid4().hex[:12]}",
        "ts": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "hour_local": now.astimezone(LOCAL_TZ).hour,
        "service": service, "event": event, "method": request.method, "path": request.path,
        "status": status, "src_ip": client_ip(), "user_agent": request.headers.get("User-Agent", ""),
    }
    if session := getattr(g, "session", None):
        # session_id modela a sessão do app do cliente. O acesso de suporte é
        # identificado pelo usuário (staff), como no log sintético.
        record["user"] = session["username"]
        if session["role"] == "customer":
            record["session_id"] = session["public_id"]
    g.logged = True
    send_event(record | fields)


def client_ip() -> str:
    # O cabeçalho só vale atrás do nginx, que sempre o sobrescreve.
    forwarded = request.headers.get("X-Real-IP") if TRUST_PROXY else None
    return forwarded or request.remote_addr or ""


def create_app() -> Flask:
    app = Flask(__name__)
    app.json.ensure_ascii = False
    db = create_database()
    partner_key = os.environ.get("PARTNER_API_KEY") or secrets.token_urlsafe(24)

    def one(sql: str, *values: Any) -> sqlite3.Row | None:
        return db.execute(sql, values).fetchone()

    def require_session(role: str) -> sqlite3.Row:
        if g.session is None:
            abort(401)
        if g.session["role"] != role:
            abort(403)
        return g.session

    def body(*names: str) -> list[str]:
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not all(isinstance(data.get(n), str) for n in names):
            abort(400)
        return [data[n] for n in names]

    @app.before_request
    def load_session() -> None:
        g.session = one(
            "SELECT s.public_id, u.username, u.role, u.account_id FROM sessions s "
            "JOIN users u USING (username) WHERE s.token = ?", request.cookies.get("session", ""))

    @app.after_request
    def finish(response: Response) -> Response:
        if not getattr(g, "logged", False) and request.path != "/health":
            log_event("http_request", "edge", response.status_code)
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.errorhandler(400)
    @app.errorhandler(401)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    def error(exc: Any) -> tuple[Response, int]:
        return jsonify(error=exc.name), exc.code

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    @app.get("/health")
    def health() -> Response:
        return jsonify(status="ok")

    @app.post("/api/login")
    def login() -> Any:
        username, password = body("username", "password")
        user = one("SELECT * FROM users WHERE username = ?", username)
        if user is None or not check_password_hash(user["password_hash"], password):
            log_event("login_failed", "auth", 401, user=username,
                      reason="bad_password" if user else "unknown_user")
            return jsonify(error="Usuário ou senha inválidos"), 401
        token, public_id = secrets.token_urlsafe(32), f"s-{secrets.token_hex(5)}"
        db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (token, public_id, username))
        log_event("login_success", "auth", 200, user=username, session_id=public_id, mfa=False)
        response = jsonify(username=username, role=user["role"], account_id=user["account_id"])
        response.set_cookie("session", token, httponly=True, samesite="Strict")
        return response

    @app.post("/api/logout")
    def logout() -> Response:
        db.execute("DELETE FROM sessions WHERE token = ?", (request.cookies.get("session", ""),))
        response = jsonify(ok=True)
        response.delete_cookie("session")
        return response

    @app.get("/api/accounts/<int:account_id>")
    def account(account_id: int) -> Any:
        require_session("customer")
        row = one("SELECT * FROM accounts WHERE id = ?", account_id)
        log_event("account_view", "core", 200 if row else 404, account_id=account_id)
        if row is None:
            return jsonify(error="Conta não encontrada"), 404
        return jsonify(dict(row))

    @app.get("/api/transactions")
    def transactions() -> Response:
        session = require_session("customer")
        query = request.args.get("q", "")[:200]
        rows = db.execute(
            "SELECT id, description, amount_cents FROM transactions "
            "WHERE account_id = ? AND description LIKE ? ORDER BY id DESC",
            (session["account_id"], f"%{query}%")).fetchall()
        log_event("tx_search", "core", 200, query=query, result_count=len(rows))
        return jsonify([dict(r) for r in rows])

    @app.post("/api/pix-keys")
    def add_pix_key() -> Any:
        session = require_session("customer")
        (key,) = body("pix_key")
        db.execute("INSERT INTO pix_keys VALUES (?, ?)", (session["account_id"], key[:80]))
        log_event("pix_key_added", "core", 201)
        return jsonify(ok=True), 201

    @app.post("/api/pix")
    def pix() -> Any:
        session = require_session("customer")
        data = request.get_json(silent=True)
        amount = data.get("amount_cents") if isinstance(data, dict) else None
        if type(amount) is not int or amount <= 0:
            abort(400)
        balance = one("SELECT balance_cents FROM accounts WHERE id = ?", session["account_id"])[0]
        if amount > balance:
            log_event("pix_transfer", "core", 422, amount_cents=amount)
            return jsonify(error="Saldo insuficiente"), 422
        db.execute("UPDATE accounts SET balance_cents = balance_cents - ? WHERE id = ?",
                   (amount, session["account_id"]))
        db.execute("INSERT INTO transactions (account_id, description, amount_cents) "
                   "VALUES (?, 'Pix enviado', ?)", (session["account_id"], -amount))
        log_event("pix_transfer", "core", 201, amount_cents=amount)
        return jsonify(ok=True), 201

    @app.get("/api/support/customers/<int:account_id>")
    def support_customer(account_id: int) -> Any:
        require_session("support")
        row = one("SELECT a.id, a.owner, u.username FROM accounts a "
                  "JOIN users u ON u.account_id = a.id WHERE a.id = ?", account_id)
        if row is None:
            abort(404)
        ticket = request.args.get("ticket", "")[:40]
        log_event("support_view", "support", 200, customer=row["username"],
                  **({"ticket": ticket} if ticket else {}))
        return jsonify(dict(row))

    @app.get("/api/partner/export")
    def partner_export() -> Any:
        if not secrets.compare_digest(request.headers.get("X-Api-Key", "").encode(),
                                      partner_key.encode()):
            abort(401)
        rows = db.execute("SELECT id, description, amount_cents FROM transactions").fetchall()
        log_event("partner_export", "partner", 200, api_key_id="key-conciliadora",
                  record_count=len(rows))
        return jsonify([dict(r) for r in rows])

    return app


if __name__ == "__main__":
    # Um processo e sem threads: a conexão em memória é compartilhada.
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"), port=8000, threaded=False)
