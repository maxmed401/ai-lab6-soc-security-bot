"""Вебзастосунок SOC-бота: REST API + вбудований чат.

Лише стандартна бібліотека Python: http.server, json, urllib, pathlib.
Запуск: python app.py [--host 127.0.0.1] [--port 8080]
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import re
import sys
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from bot.engine import SOCEngine
from bot.memory import DialogMemory

ROOT_DIR = Path(__file__).resolve().parent
STATIC_DIR = ROOT_DIR / "static"
MAX_BODY_BYTES = 1_000_000
SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
MIME_OVERRIDES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
}


class SessionStore:
    """Сесії браузера: кожна має власну DialogMemory на 5 реплік."""

    def __init__(self, max_sessions: int = 200, ttl_seconds: int = 6 * 60 * 60) -> None:
        self.max_sessions = max_sessions
        self.ttl_seconds = ttl_seconds
        self._sessions: OrderedDict[str, tuple[DialogMemory, float]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, session_id: str) -> DialogMemory:
        now = time.time()
        with self._lock:
            self._prune(now)
            entry = self._sessions.get(session_id)
            if entry is None:
                memory = DialogMemory(max_turns=5)
                self._sessions[session_id] = (memory, now)
                if len(self._sessions) > self.max_sessions:
                    self._sessions.popitem(last=False)
            else:
                memory, _ = entry
                self._sessions[session_id] = (memory, now)
                self._sessions.move_to_end(session_id)
            return self._sessions[session_id][0]

    def _prune(self, now: float) -> None:
        expired = [
            key
            for key, (_, last_seen) in self._sessions.items()
            if now - last_seen > self.ttl_seconds
        ]
        for key in expired:
            self._sessions.pop(key, None)

    def count(self) -> int:
        with self._lock:
            return len(self._sessions)


class SOCServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        engine: SOCEngine,
    ) -> None:
        self.engine = engine
        self.sessions = SessionStore()
        self.created_at = datetime.now()
        super().__init__(server_address, handler_class)


class SOCRequestHandler(BaseHTTPRequestHandler):
    server_version = "SOCBot/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------- utilities
    @property
    def soc_server(self) -> SOCServer:
        return self.server  # type: ignore[return-value]

    def log_message(self, fmt: str, *args: Any) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        print(f"[{stamp}] {self.address_string()} {fmt % args}", file=sys.stderr, flush=True)

    def handle_one_request(self) -> None:
        # Браузер може закрити keep-alive з'єднання — це не помилка сервера.
        try:
            super().handle_one_request()
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            self.close_connection = True

    def _send_bytes(
        self,
        body: bytes,
        *,
        status: int = 200,
        content_type: str = "application/octet-stream",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'",
        )
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self._send_bytes(body, status=status, content_type="application/json; charset=utf-8")

    def _send_error_json(self, status: int, message: str, **extra: Any) -> None:
        payload = {"status": "error", "code": status, "error": message}
        payload.update(extra)
        self._send_json(payload, status=status)

    def _read_json_body(self) -> dict[str, Any] | None:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            self._send_error_json(HTTPStatus.LENGTH_REQUIRED, "Потрібен заголовок Content-Length.")
            return None
        try:
            length = int(length_header)
        except ValueError:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Некоректний Content-Length.")
            return None
        if length <= 0:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Порожнє тіло запиту.")
            return None
        if length > MAX_BODY_BYTES:
            self._send_error_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Тіло запиту завелике.")
            return None
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, f"Некоректний JSON: {exc}.")
            return None
        if not isinstance(payload, dict):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "JSON має бути об'єктом.")
            return None
        return payload

    def _normalize_session_id(self, value: Any) -> str:
        if isinstance(value, str) and SESSION_RE.match(value):
            return value
        return f"anon-{uuid.uuid4().hex[:12]}"

    def _serve_static(self, relative_path: str) -> None:
        relative_path = unquote(relative_path)
        if not relative_path or relative_path.endswith("/"):
            relative_path = "index.html"
        candidate = (STATIC_DIR / relative_path).resolve()
        try:
            candidate.relative_to(STATIC_DIR.resolve())
        except ValueError:
            self._send_error_json(HTTPStatus.FORBIDDEN, "Доступ заборонено.")
            return
        if not candidate.is_file():
            self._send_error_json(HTTPStatus.NOT_FOUND, "Файл не знайдено.", path=relative_path)
            return
        suffix = candidate.suffix.lower()
        content_type = MIME_OVERRIDES.get(
            suffix, mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        )
        try:
            body = candidate.read_bytes()
        except OSError:
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, "Не вдалося прочитати файл.")
            return
        self._send_bytes(body, content_type=content_type)

    # ------------------------------------------------------------------- GET
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/":
            self._serve_static("index.html")
            return
        if path == "/api/health":
            health = self.soc_server.engine.health()
            health["sessions"] = self.soc_server.sessions.count()
            self._send_json(health)
            return
        if path == "/api/intents":
            self._send_json(self.soc_server.engine.intents_catalog())
            return
        if path == "/favicon.ico":
            self._send_bytes(b"", status=HTTPStatus.NO_CONTENT)
            return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/") :])
            return
        if Path(path).suffix:
            # Дозволяємо прямі посилання /style.css та /app.js для зручності.
            self._serve_static(path.lstrip("/"))
            return
        self._send_error_json(HTTPStatus.NOT_FOUND, "Маршрут не знайдено.", path=path)

    # ------------------------------------------------------------------ POST
    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path != "/api/chat":
            self._send_error_json(
                HTTPStatus.NOT_FOUND,
                "Маршрут не знайдено. Доступний POST /api/chat.",
                path=path,
            )
            return

        payload = self._read_json_body()
        if payload is None:
            return

        message = payload.get("message")
        if not isinstance(message, str) or not message.strip():
            self._send_error_json(
                HTTPStatus.BAD_REQUEST,
                "Поле 'message' має бути непорожнім рядком.",
            )
            return
        if len(message) > 2000:
            self._send_error_json(
                HTTPStatus.BAD_REQUEST,
                "Повідомлення задовге (максимум 2000 символів).",
            )
            return

        session_id = self._normalize_session_id(payload.get("session_id"))
        memory = self.soc_server.sessions.get(session_id)

        try:
            result = self.soc_server.engine.chat(message, memory=memory)
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return
        except Exception as exc:  # noqa: BLE001 - сервер не має падати через один запит
            print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "Внутрішня помилка сервера під час обробки повідомлення.",
            )
            return

        result["session_id"] = session_id
        self._send_json(result, status=HTTPStatus.OK)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SOC-бот: лабораторна робота №6 (TF-IDF + правила + DialogMemory)."
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("SOC_BOT_HOST", "127.0.0.1"),
        help="Адреса прив'язки (за замовчуванням 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("SOC_BOT_PORT", "8080")),
        help="Порт (за замовчуванням 8080).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not (0 <= args.port <= 65535):
        print(f"Некоректний порт: {args.port}", file=sys.stderr)
        return 2

    engine = SOCEngine(ROOT_DIR)
    try:
        server = SOCServer((args.host, args.port), SOCRequestHandler, engine)
    except OSError as exc:
        print(f"Не вдалося запустити сервер на {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 1

    host, port = server.server_address[:2]
    display_host = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    print("=" * 64, flush=True)
    print(" SOC AI Bot — лабораторна робота №6", flush=True)
    print(f" Чат:  http://{display_host}:{port}/", flush=True)
    print(f" API:  http://{display_host}:{port}/api/chat", flush=True)
    print(f" Health: http://{display_host}:{port}/api/health", flush=True)
    print(" Ctrl+C — зупинити сервер", flush=True)
    print("=" * 64, flush=True)

    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        print("\nСервер зупиняється...", flush=True)
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
