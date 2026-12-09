#!/usr/bin/env python3
"""Карта позиционирования с именными работами и журналом преподавателя.

Локальный запуск: задайте TEACHER_PASSWORD и выполните python3 app.py.
На Render также задайте DATABASE_URL. Для сборки статической страницы:
python3 app.py pages https://ИМЯ-СЕРВИСА.onrender.com
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from records import ApiError, Records

COMPANIES = {"mwb", "des", "wagen"}
ROOM_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,48}")
MAX_BODY = 64 * 1024
ADMIN_SESSION_SECONDS = 8 * 60 * 60


def read_room(value):
    if not isinstance(value, str) or not ROOM_PATTERN.fullmatch(value):
        raise ApiError(400, "Название комнаты должно содержать от 1 до 48 латинских букв, цифр, дефисов или подчёркиваний")
    return value


def read_point(data):
    company = data.get("company")
    c, v = data.get("c"), data.get("v")
    if not isinstance(company, str) or company not in COMPANIES:
        raise ApiError(400, "Неизвестный производитель")
    if type(c) is not int or type(v) is not int or not (20 <= c <= 100 and 5 <= v <= 145):
        raise ApiError(400, "Ожидаются целые координаты C от 20 до 100 и V от 5 до 145")
    return company, {"c": c, "v": v}


def render_html(api_base=""):
    return HTML_TEMPLATE.replace("__API_BASE__", html.escape(api_base, quote=True))


class TeacherAccess:
    def __init__(self, password):
        secret = password.encode("utf-8")
        self.password_hash = hashlib.sha256(secret).digest()
        self.signing_key = hashlib.pbkdf2_hmac("sha256", secret, b"mwb-classroom-teacher-v2", 480000)
        self.attempts = {}
        self.lock = threading.Lock()

    def signature(self, payload):
        return hmac.digest(self.signing_key, payload.encode("ascii"), "sha256").hex()

    def login(self, password, client):
        if not isinstance(password, str) or not 1 <= len(password) <= 1024:
            raise ApiError(400, "Введите пароль преподавателя")
        now = time.time()
        with self.lock:
            self.attempts = {ip: attempts for ip, attempts in self.attempts.items() if attempts[1] > now}
            count, until = self.attempts.get(client, (0, now + 60))
            if count >= 12:
                raise ApiError(429, "Слишком много попыток. Повторите вход через минуту")
            if not hmac.compare_digest(self.password_hash, hashlib.sha256(password.encode("utf-8")).digest()):
                self.attempts[client] = (count + 1, until)
                raise ApiError(401, "Неверный пароль преподавателя")
            self.attempts.pop(client, None)
        payload = f"{int(now) + ADMIN_SESSION_SECONDS}.{secrets.token_hex(18)}"
        return {"token": payload + "." + self.signature(payload)}

    def authorize(self, authorization):
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() == "bearer" and re.fullmatch(r"[0-9]{10,11}\.[a-f0-9]{36}\.[a-f0-9]{64}", token):
            payload, signature = token.rsplit(".", 1)
            if int(payload.split(".", 1)[0]) > time.time() and hmac.compare_digest(signature, self.signature(payload)):
                return
        raise ApiError(401, "Войдите с паролем преподавателя")


class MapHandler(BaseHTTPRequestHandler):
    server_version = "MWB"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, fmt, *args):
        # Не журналируем участников и параметры запросов.
        pass

    def send_content(self, status, content=b"", mime="application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()
        if self.command != "HEAD" and content:
            self.wfile.write(content)

    def send_json(self, status, obj):
        self.send_content(status, json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    def read_json(self):
        if self.headers.get_content_type() != "application/json":
            raise ApiError(415, "Ожидается application/json")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise ApiError(411, "Не указана длина запроса")
        if not 0 < length <= MAX_BODY:
            raise ApiError(413, "Некорректный размер запроса")
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise ApiError(400, "Некорректный JSON")
        if not isinstance(data, dict):
            raise ApiError(400, "Ожидается объект JSON")
        return data

    def get_route(self):
        url = urlsplit(self.path)
        if url.path in ("/", "/index.html"):
            self.send_content(200, self.server.homepage, "text/html; charset=utf-8")
            return
        if url.path == "/healthz":
            self.send_json(200, {"ok": True})
            return
        if url.path == "/favicon.ico":
            self.send_content(204, mime="image/x-icon")
            return
        query = parse_qs(url.query, keep_blank_values=True, max_num_fields=16)
        store = self.server.classroom
        if url.path.startswith("/api/admin/"):
            self.server.teacher.authorize(self.headers.get("Authorization"))
        if url.path == "/api/admin/journal":
            result = store.journal()
        elif url.path == "/api/admin/answer":
            result = store.answer(query.get("id", [""])[0])
        elif url.path in ("/api/state", "/api/config"):
            room = read_room(query.get("room", ["mba"])[0])
            result = store.snapshot(room) if url.path.endswith("/state") else store.config(room)
        else:
            raise ApiError(404, "Страница не найдена")
        self.send_json(200, result)

    def post_route(self):
        path = urlsplit(self.path).path
        if path.startswith("/api/admin/") and path != "/api/admin/login":
            self.server.teacher.authorize(self.headers.get("Authorization"))
        data = self.read_json()
        if path == "/api/admin/login":
            self.send_json(200, self.server.teacher.login(data.get("password"), self.client_address[0]))
            return
        store = self.server.classroom
        room = read_room(data.get("room", "mba"))
        if path == "/api/admin/config":
            result = store.configure(room, data.get("discipline"), data.get("groups"))
        elif path == "/api/join":
            result = store.join(room, data.get("joinKey"), data.get("fullName"), data.get("group"))
        elif path == "/api/reset":
            result = store.change(room, data.get("token"))
        elif path == "/api/point":
            company, point = read_point(data)
            result = store.change(room, data.get("token"), company, point)
        elif path == "/api/submit":
            result = store.submit(room, data.get("token"))
        else:
            raise ApiError(404, "Маршрут не найден")
        self.send_json(200, result)

    def dispatch(self, route):
        try:
            try:
                route()
            except ApiError as exc:
                self.send_json(exc.status, {"error": str(exc)})
            except ValueError:
                self.send_json(400, {"error": "Проверьте параметры запроса"})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception as exc:
            # В журнал попадает тип исключения, без запросов, ФИО и строк подключения.
            print(f"Ошибка обработки запроса: {type(exc).__name__}", file=sys.stderr, flush=True)
            self.send_json(503, {"error": "Сервис временно недоступен. Повторите запрос"})

    def do_GET(self):
        self.dispatch(self.get_route)

    do_HEAD = do_GET

    def do_POST(self):
        self.dispatch(self.post_route)

    def do_OPTIONS(self):
        self.send_content(HTTPStatus.NO_CONTENT)


class MapServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address, classroom, teacher):
        self.classroom = classroom
        self.teacher = teacher
        self.homepage = render_html().encode("utf-8")
        super().__init__(address, MapHandler)


def api_origin(url):
    url = url.strip().rstrip("/")
    try:
        p = urlsplit(url)
        _ = p.port  # проверяем формат номера порта
        host = p.hostname
    except ValueError:
        raise argparse.ArgumentTypeError("Проверьте адрес сервера")
    if (p.scheme not in ("https", "http") or not host or p.username is not None or p.password is not None
            or p.path or p.query or p.fragment or any(ch.isspace() for ch in url)):
        raise argparse.ArgumentTypeError("Укажите полный адрес сервиса без пути и параметров")
    if p.scheme != "https" and host not in ("localhost", "127.0.0.1", "::1"):
        raise argparse.ArgumentTypeError("Для опубликованного сервиса укажите HTTPS-адрес")
    return url


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=None, help="порт сервера, по умолчанию 8000 или PORT")
    parser.add_argument("--host", default=None, help="адрес прослушивания (локально 127.0.0.1)")
    sub = parser.add_subparsers(dest="command")
    pages = sub.add_parser("pages", help="собрать страницу для GitHub Pages в docs/")
    pages.add_argument("api_url", type=api_origin, help="HTTPS-адрес Python-сервиса на Render")
    args = parser.parse_args()
    if args.command == "pages":
        dest = Path(__file__).resolve().parent / "docs"
        dest.mkdir(exist_ok=True)
        page = dest / "index.html"
        page.write_text(render_html(args.api_url), encoding="utf-8")
        (dest / ".nojekyll").touch()
        print(f"Готово: {page}\nОбщий сервер: {args.api_url}")
        return
    try:
        port = args.port if args.port is not None else int(os.environ.get("PORT", "8000"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        parser.error("Порт должен быть целым числом от 1 до 65535")
    host = args.host or ("0.0.0.0" if "PORT" in os.environ or "RENDER" in os.environ else "127.0.0.1")
    password = os.environ.get("TEACHER_PASSWORD", "")
    if not 12 <= len(password) <= 1024:
        parser.error("Задайте TEACHER_PASSWORD длиной от 12 до 1024 символов")
    database_url = os.environ.get("DATABASE_URL")
    if os.environ.get("RENDER") and not database_url:
        parser.error("Для сохранения журнала на Render задайте DATABASE_URL")
    sqlite_path = os.environ.get("SQLITE_PATH")
    if not database_url and not sqlite_path:
        folder = Path.home() / ".mwb-map"
        folder.mkdir(mode=0o700, exist_ok=True)
        sqlite_path = str(folder / "classroom.sqlite3")
    try:
        classroom = Records(database_url=database_url, sqlite_path=sqlite_path)
    except Exception as exc:
        parser.exit(1, f"Не удалось открыть хранилище ({type(exc).__name__}). Проверьте DATABASE_URL, установку зависимостей или путь SQLite.\n")
    try:
        server = MapServer((host, port), classroom, TeacherAccess(password))
    except OSError as exc:
        parser.exit(1, f"Не удалось открыть сервер на {host}:{port}: {exc}\n")
    with server:
        print(f"Карта запущена на {host}:{port}. Экран преподавателя: http://127.0.0.1:{port}/?room=mba-01&view=teacher", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


HTML_TEMPLATE = r'''<!doctype html>
<html lang="ru">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="api-base" content="__API_BASE__">
    <meta name="color-scheme" content="light">
    <title>Карта позиционирования</title>
    <style>
    :root {
      font: 16px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;
      color: #192f4a;
      background: #f4f6fa;
      font-synthesis: none;
      --navy: #203864;
      --plum: #803d66;
      --muted: #52647a;
      --line: #d6e0ea;
      --paper: #fff;
      --focus: #116a99;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
    }

    button,input,select {
      font: inherit;
    }

    button,a,input,select {
      touch-action: manipulation;
    }

    button {
      cursor: pointer;
    }

    button:disabled,select:disabled {
      cursor: default;
      opacity: .5;
    }

    button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,svg:focus-visible,summary:focus-visible {
      outline: 3px solid var(--focus);
      outline-offset: 3px;
    }

    [hidden] {
      display: none!important;
    }

    .page {
      max-width: 1380px;
      margin: auto;
      padding: clamp(16px,3vw,44px);
    }

    header {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 15px;
      margin-bottom: 19px;
    }

    .course {
      font-size: .77rem;
      letter-spacing: .085em;
      font-weight: 720;
      color: var(--plum);
      text-transform: uppercase;
    }

    h1,h2,p {
      margin: 0;
    }

    h1 {
      font-size: clamp(1.75rem,4vw,3.05rem);
      line-height: 1.04;
      letter-spacing: -.043em;
      font-weight: 710;
      color: var(--navy);
      margin: 7px 0 9px;
    }

    h2 {
      font-size: 1.1rem;
      letter-spacing: -.025em;
      color: var(--navy);
    }

    .sub,.muted {
      color: var(--muted);
    }

    .sub {
      font-size: 1rem;
    }

    .status {
      white-space: nowrap;
      display: inline-flex;
      align-items: center;
      gap: 7px;
      color: var(--muted);
      font-size: .82rem;
      font-weight: 650;
      margin-top: 3px;
    }

    .status::before {
      content: "";
      height: 8px;
      width: 8px;
      border-radius: 50%;
      background: #a77c49;
    }

    .status[data-state=online]::before {
      background: #13765e;
    }

    .status[data-state=offline]::before {
      background: #ba513b;
    }

    .room-bar,.actions,.choice-list,.tools {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .room-bar {
      justify-content: space-between;
      border-top: 1px solid var(--line);
      padding: 16px 0 20px;
      gap: 10px 24px;
    }

    .room-id {
      color: var(--muted);
      font-size: .91rem;
      overflow-wrap: anywhere;
    }

    .room-id b {
      color: #263d57;
    }

    .room-id .who {
      display: inline-block;
      margin-left: 10px;
      border-left: 1px solid #bbc8d5;
      padding-left: 13px;
      font-weight: 640;
      color: var(--navy);
    }

    button,.button-link {
      border: 1px solid #bdcad8;
      background: #fff;
      color: var(--navy);
      font-weight: 620;
      font-size: .86rem;
      border-radius: 8px;
      min-height: 38px;
      padding: 7px 12px;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      line-height: 1.25;
    }

    button:hover:enabled,.button-link:hover {
      border-color: #879bb0;
      background: #f2f5f9;
    }

    .primary {
      background: var(--navy);
      color: #fff;
      border-color: var(--navy);
    }

    .primary:hover:enabled {
      background: #2d4d7b;
    }

    .room-link {
      width: 100%;
      margin-top: 5px;
    }

    .layout {
      display: grid;
      grid-template-columns: minmax(0,1fr) minmax(270px,325px);
      gap: 18px;
      align-items: start;
    }

    .panel {
      background: var(--paper);
      border: 1px solid var(--line);
      border-radius: 15px;
    }

    .map-panel {
      min-width: 0;
      padding: clamp(14px,2.4vw,26px);
    }

    .side-panel {
      padding: 18px 20px;
    }

    .sidebar {
      display: grid;
      gap: 14px;
    }

    .map-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 12px;
    }

    .filter {
      color: var(--muted);
      font-size: .83rem;
      display: flex;
      align-items: center;
      gap: 6px;
      min-width: 0;
    }

    .filter select {
      max-width: 195px;
      color: var(--navy);
      border: 1px solid #bdcad8;
      border-radius: 6px;
      background: #fff;
      padding: 6px 22px 6px 7px;
      font-size: .86rem;
      min-height: 36px;
    }

    .choice-list {
      gap: 7px;
      margin: 9px 0 0;
    }

    .company-choice {
      border-radius: 20px;
      gap: 7px;
      padding: 7px 13px;
    }

    .company-choice[aria-pressed=true] {
      border: 2px solid var(--tone);
      padding: 6px 12px;
      background: var(--tint);
    }

    .swatch {
      flex: none;
      display: inline-block;
      border-radius: 50%;
      height: 11px;
      width: 11px;
      background: var(--tone);
    }

    .chart-wrap {
      padding-top: 10px;
    }

    .axis-label {
      font-size: .83rem;
      font-weight: 650;
      color: #354b64;
      margin-left: 3px;
    }

    .x-label {
      text-align: center;
      margin: 2px 0 0;
    }

    #plot {
      display: block;
      width: 100%;
      height: clamp(320px,47vh,465px);
      touch-action: none;
      user-select: none;
      -webkit-user-select: none;
      border-radius: 3px;
      color: #213b58;
    }

    #plot[data-editable=true] {
      cursor: crosshair;
    }

    #plot[data-editable=true] .company-marker[data-mine=true] {
      cursor: grab;
    }

    #plot.dragging {
      cursor: grabbing;
    }

    .tick {
      font-size: 11px;
      fill: #536a80;
    }

    .sector {
      font-size: clamp(10px,1vw,13px);
      fill: #6a7989;
      font-weight: 530;
      paint-order: stroke;
      stroke: #fff;
      stroke-width: 3px;
      stroke-linejoin: round;
    }

    .point-label {
      font-size: 12px;
      font-weight: 690;
      paint-order: stroke;
      stroke: #fff;
      stroke-width: 3.2px;
      stroke-linejoin: round;
      pointer-events: none;
    }

    .statusline {
      margin: 13px 0 0;
      padding-top: 11px;
      border-top: 1px solid #e6ebf0;
      color: #52647a;
      font-size: .83rem;
      min-height: 32px;
    }

    .statusline strong {
      color: var(--navy);
    }

    #notice {
      color: #294c6c;
      font-size: .87rem;
      font-weight: 610;
      min-height: 1.3em;
      margin-top: 5px;
    }

    #notice[data-error=true] {
      color: #963d34;
    }

    .side-panel p {
      font-size: .88rem;
      color: var(--muted);
      margin: 5px 0 10px;
    }

    .data {
      border-collapse: collapse;
      width: 100%;
      font-size: .86rem;
    }

    .data th,.data td {
      text-align: right;
      border-bottom: 1px solid #e3e9ee;
      padding: 8px 3px;
    }

    .data th:first-child,.data td:first-child {
      text-align: left;
    }

    .data thead {
      color: #5a6e81;
      font-size: .75rem;
    }

    .data th {
      font-weight: 650;
    }

    .data tr:last-child td {
      border-bottom: 0;
    }

    .data .swatch {
      margin-right: 5px;
      width: 9px;
      height: 9px;
    }

    .form-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 9px;
      margin: 10px 0;
    }

    .num label {
      font-size: .81rem;
      color: var(--muted);
      display: block;
    }

    .num input,.room-link input {
      background: #fff;
      color: #172d47;
      border: 1px solid #b9c9d6;
      border-radius: 7px;
      padding: 7px 9px;
      width: 100%;
      font-variant-numeric: tabular-nums;
      min-height: 36px;
    }

    .form-actions {
      display: flex;
      gap: 7px;
      flex-wrap: wrap;
    }

    .people {
      list-style: none;
      padding: 0;
      margin: 6px 0 0;
      max-height: 30vh;
      overflow: auto;
    }

    .people li {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 6px 0;
      border-bottom: 1px solid #e3e9ee;
      gap: 6px;
      font-size: .85rem;
    }

    .people li:last-child {
      border: 0;
    }

    .people span {
      color: var(--muted);
      font-size: .8rem;
    }

    #peopleEmpty {
      margin-bottom: 0;
    }

    .inspect {
      margin: 8px 0 0;
      font-size: .85rem;
      color: #354b64;
      overflow-wrap: anywhere;
    }

    .point-details {
      list-style: none;
      margin: 7px 0 0;
      padding: 0;
      font-size: .85rem;
      color: #354b64;
    }

    .point-details li {
      padding: 3px 0;
    }

    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0,0,0,0);
      white-space: nowrap;
      border: 0;
    }

    @media(max-width:850px) {
      .layout {
        grid-template-columns: minmax(0,1fr) minmax(224px,255px);
        gap: 11px;
      }
      .side-panel {
        padding: 13px;
      }
      .map-panel {
        padding: 14px;
      }
      .map-top {
        align-items: flex-start;
      }
      .filter>span {
        display: none;
      }
    }

    @media(max-width:675px) {
      .layout {
        display: flex;
        flex-direction: column;
      }
      .map-panel,.sidebar {
        width: 100%;
      }
      .page {
        padding: 14px;
      }
      .sidebar {
        grid-template-columns: minmax(0,1fr);
        gap: 10px;
      }
      .map-top {
        align-items: center;
      }
      .room-bar {
        align-items: flex-start;
        padding: 11px 0 13px;
      }
      .room-id .who {
        margin-left: 7px;
        padding-left: 8px;
      }
      header {
        flex-wrap: wrap;
        gap: 2px;
        margin-bottom: 9px;
      }
      .status {
        margin-top: 0;
      }
      .actions button,.actions a {
        min-height: 34px;
      }
      .sub {
        font-size: .9rem;
      }
      .choice-list {
        gap: 4px;
      }
      .company-choice {
        font-size: .79rem;
        padding: 6px 8px;
        gap: 5px;
      }
      .company-choice[aria-pressed=true] {
        padding: 5px 7px;
      }
      .chart-wrap {
        padding-top: 8px;
      }
      #plot {
        height: clamp(300px,44vh,395px);
      }
      .sector {
        font-size: 10px;
      }
      .people {
        max-height: 230px;
      }
    }

    @media(prefers-reduced-motion:reduce) {
      * {
        scroll-behavior: auto!important;
      }
    }

    @media print {
      body {
        background: #fff;
      }
      .page {
        padding: 0;
      }
      .actions,.edit-only,.status,.room-bar,.statusline,#notice {
        display: none;
      }
      .layout {
        display: block;
      }
      .sidebar {
        margin-top: 15px;
      }
    }
    .entry, .tool-box { padding: clamp(14px, 2vw, 23px); margin-bottom: 12px; }
    .entry p { margin-top: 5px; }
    .fields { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; margin-top: 14px; }
    .fields label { display: grid; gap: 5px; min-width: 0; width: min(100%, 315px); color: var(--navy); font-size: .9rem; font-weight: 600; }
    .fields input,.fields select,.fields textarea { width: 100%; padding: 8px 10px; min-height: 39px; border: 1px solid #bdcad8; border-radius: 6px; background: white; color: var(--navy); font: inherit; }
    .fields textarea { resize: vertical; }
    .feedback:not(:empty) { margin: 10px 0; font-size: .92rem; color: var(--plum); }
    .tool-box summary { cursor: pointer; color: var(--navy); font-weight: 650; }
    .journal-head,.submit-strip { display: flex; align-items: center; flex-wrap: wrap; gap: 12px; margin: 14px 0 3px; color: var(--muted); font-size: .88rem; }
    .submit-strip { border-top: 1px solid var(--line); padding-top: 12px; }
    .table-wrap { overflow-x: auto; margin-top: 8px; }
    .table-wrap table { width: 100%; text-align: left; border-collapse: collapse; }
    .table-wrap th,.table-wrap td { padding: 9px 10px; border-bottom: 1px solid var(--line); }
    .table-wrap th { color: var(--muted); font-size: .84rem; }
    .table-wrap a { color: var(--navy); }
    #answerMeta, #answerName, #disciplineLabel, .table-wrap td { overflow-wrap: anywhere; }
    @media print { .admin-tools, #loginPanel, #submissionControls { display: none; } }
  </style>
  </head>
  <body>
    <main class="page">
      <header>
        <div>
          <div class="course" id="disciplineLabel">Практикум</div>
          <h1>Позиционирование автопроизводителей</h1>
          <p class="sub" id="intro">Выберите компанию, затем нажмите на карту. Свою точку можно перетащить в другое место.</p>
        </div>
        <div class="status" id="connection" role="status" data-state="pending">Подключение…</div>
      </header>
      <div class="room-bar">
        <div class="room-id">Комната <b id="roomName"></b>
          <span id="identity" class="who"></span>
        </div>
        <div class="actions">
          <a class="button-link" id="backToRoom" hidden>К экрану преподавателя</a>
          <button type="button" id="logOut" hidden>Выйти</button>
          <button type="button" id="share" hidden>Ссылка для студентов</button>
          <a hidden id="teacherLink" class="button-link" target="_blank" rel="noopener">Экран преподавателя</a>
        </div>
        <label class="room-link" id="shareFallback" hidden>Скопируйте ссылку <input id="roomUrl" readonly>
        </label>
      </div>
      <noscript>Для общей карты включите JavaScript в браузере.</noscript>
      <section class="panel entry" hidden id="enrollPanel">
        <h2>Вход на практикум</h2>
        <p id="enrollInfo">Укажите ФИО и выберите свою группу. ФИО будет видно преподавателю в журнале.</p>
        <form id="enrollForm" class="fields" hidden>
          <label>Фамилия, имя, отчество (при наличии)<input id="fullName" name="name" autocomplete="name" maxlength="160" required></label>
          <label>Группа<select id="groupSelect" required></select></label>
          <button class="primary" type="submit">Открыть карту</button>
        </form>
        <p class="feedback" role="status" id="enrollMsg"></p>
      </section>
      <section class="panel entry" hidden id="loginPanel">
        <h2>Вход преподавателя</h2>
        <form id="loginForm" class="fields">
          <label>Пароль преподавателя<input id="password" type="password" autocomplete="current-password" maxlength="1024" required></label>
          <button class="primary" type="submit">Войти</button>
        </form>
        <p class="feedback" role="status" id="loginMsg"></p>
      </section>
      <section id="adminPanel" class="admin-tools" aria-label="Управление практикумом" hidden>
        <details id="settingsBox" class="panel tool-box">
          <summary>Настройки занятия</summary>
          <form id="settingsForm" class="fields">
            <label>Название дисциплины<input id="discipline" maxlength="160" required></label>
            <label>Номера групп, по одному на строке<textarea id="groupList" rows="3" required></textarea></label>
            <button type="submit" class="primary">Сохранить</button>
          </form>
          <p class="feedback" role="status" id="settingsMsg"></p>
        </details>
        <details id="journalBox" class="panel tool-box">
          <summary>Журнал сданных работ</summary>
          <div class="journal-head"><span>Все занятия · время московское (UTC+3)</span><button type="button" id="refreshJournal">Обновить</button></div>
          <p class="feedback" role="status" id="journalMsg"></p>
          <div class="table-wrap" id="journalTable" hidden>
            <table><thead><tr><th>ФИО студента</th><th>Группа</th><th>Дисциплина</th><th>Дата и время сдачи</th><th>Работа</th></tr></thead><tbody id="journalRows"></tbody></table>
          </div>
        </details>
      </section>
      <div id="answerPanel" class="panel entry" hidden><h2 id="answerName"></h2><p id="answerMeta"></p></div>
      <p class="feedback" id="pageMsg" role="status"></p>
      <div class="layout" hidden id="mapLayout">
        <section class="panel map-panel" aria-label="Общая карта">
          <div class="map-top">
            <h2 id="mapTitle">Карта позиций</h2>
            <label class="filter">
              <span>Показать</span>
              <select id="participantFilter" aria-label="Показать ответы участника">
                <option value="">Все участники</option>
              </select>
            </label>
          </div>
          <div id="companyBar" class="edit-only">
            <div class="choice-list" id="choices" role="group" aria-label="Компания для размещения"></div>
          </div>
          <div class="chart-wrap">
            <div class="axis-label">Ценность для покупателя V, у. е.</div>
            <svg id="plot" role="group" tabindex="0" aria-label="Карта позиций. Затраты убывают вправо, ценность растёт вверх. Стрелки перемещают выбранную точку на одну единицу." xmlns="http://www.w3.org/2000/svg"></svg>
            <div class="axis-label x-label">Затраты на автомобиль C, у. е.</div>
          </div>
          <p class="statusline" id="mapStatus"></p>
          <div id="pointInfo" class="inspect"></div>
          <p id="notice" role="status" aria-live="polite"></p>
          <div id="submissionControls" class="submit-strip" hidden>
            <button class="primary" type="button" id="submitWork">Сдать карту</button>
            <span id="submissionStatus" role="status"></span>
          </div>
        </section>
        <aside class="sidebar">
          <section class="panel side-panel">
            <h2>Исходные данные</h2>
            <p>На один автомобиль, у. е.</p>
            <table class="data">
              <thead>
                <tr>
                  <th scope="col">Компания</th>
                  <th scope="col">Затраты C</th>
                  <th scope="col">Ценность V</th>
                </tr>
              </thead>
              <tbody id="dataRows"></tbody>
            </table>
          </section>
          <section class="panel side-panel edit-only" id="editPanel">
            <h2>Точные координаты</h2>
            <p id="formCompany"></p>
            <form id="pointForm">
              <div class="form-grid">
                <div class="num">
                  <label for="cost">Затраты C</label>
                  <input id="cost" type="number" step="1" min="20" max="100" placeholder="20–100" required>
                </div>
                <div class="num">
                  <label for="value">Ценность V</label>
                  <input id="value" type="number" step="1" min="5" max="145" placeholder="5–145" required>
                </div>
              </div>
              <div class="form-actions">
                <button class="primary" type="submit" id="place">Поставить точку</button>
                <button type="button" id="reset">Сбросить мои точки</button>
              </div>
            </form>
          </section>
          <section class="panel side-panel">
            <h2 id="participantsTitle">Участники</h2>
            <p id="peopleEmpty">Ответы появятся после подключения студентов</p>
            <ul id="participants" class="people"></ul>
            <ul id="participantDetails" class="point-details"></ul>
          </section>
        </aside>
      </div>
    </main>
    <script>
'use strict';
const byId = (id)=>document.getElementById(id);
const svg = byId('plot');
const NS = 'http://www.w3.org/2000/svg';
const companies = {
    mwb: {
        name: 'MWB',
        cost: 40,
        value: 74,
        color: '#803d66',
        tint: '#f7edf3'
    },
    des: {
        name: 'Des-Se-Mer',
        cost: 90,
        value: 126,
        color: '#12716c',
        tint: '#eaf5f3'
    },
    wagen: {
        name: 'Wagen-V',
        cost: 40,
        value: 64,
        color: '#a25826',
        tint: '#fcf1e8'
    }
};
const keys = Object.keys(companies);
const params = new URLSearchParams(location.search);
const requestedRoom = params.get('room');
const room = requestedRoom === null ? 'mba' : requestedRoom;
const validRoom = /^[A-Za-z0-9_-]{1,48}$/.test(room);
const teacher = params.get('view') === 'teacher';
const answerId = teacher ? params.get('answer') : null;
const rawBase = document.querySelector('meta[name="api-base"]').content.trim();
const apiBase = rawBase.startsWith('__') ? '' : rawBase.replace(/\/+$/, '');
const participantStore = 'mwb-record-session-v2:' + JSON.stringify([
    apiBase,
    room
]);
let session = null, userKey = '', selected = 'mwb', participants = [], filter = '', inspected = null;
let online = false, writing = false, reading = false, revision = 0, drag = null, view = null;
const adminStore = 'mwb-teacher-v2:' + apiBase;
const clock = new Intl.DateTimeFormat('ru-RU', { timeZone: 'Europe/Moscow', dateStyle: 'short', timeStyle: 'medium' });
let adminToken = '', config = null, configTime = 0, journalTime = 0, answerTime = 0;
let loadingTick = false, journalLoading = false, recovering = false, answerLoaded = false;
let formSignature = '', lastPeopleKey = '', pollTimer;
function notice(message, error = false) {
    const n = byId('notice');
    n.textContent = message;
    n.dataset.error = String(error);
}
function connection(type, wording) {
    const el = byId('connection');
    el.dataset.state = type;
    el.textContent = wording;
    online = type === 'online';
}
function roomURL(asTeacher) {
    const u = new URL(location.href);
    u.search = '';
    u.hash = '';
    u.searchParams.set('room', room);
    if (asTeacher) u.searchParams.set('view', 'teacher');
    return u.href;
}
function makeTag(name, attrs = {}, content) {
    const n = document.createElementNS(NS, name);
    for (const [k, v] of Object.entries(attrs))n.setAttribute(k, String(v));
    if (content !== undefined) n.textContent = content;
    return n;
}
function clamp(x, lo, hi) {
    return Math.max(lo, Math.min(x, hi));
}
function validPoint(p) {
    return p && Number.isInteger(p.c) && p.c >= 20 && p.c <= 100 && Number.isInteger(p.v) && p.v >= 5 && p.v <= 145;
}
function safeParticipants(data) {
    if (!Array.isArray(data)) throw new Error('Сервер вернул неполные данные');
    return data.filter((r)=>r && Number.isSafeInteger(r.id) && r.id > 0).map((r)=>{
        const points = {};
        for (const key of keys)if (validPoint(r.points?.[key])) points[key] = {
            c: r.points[key].c,
            v: r.points[key].v
        };
        return {
            id: r.id,
            points
        };
    }).sort((a, b)=>a.id - b.id);
}
function getOwn() {
    return session ? participants.find((x)=>x.id === session.id) : null;
}
function myPoint() {
    return getOwn()?.points[selected] || null;
}
function mayEdit() {
    return !teacher && validRoom && online && !writing && !!session && !session.submittedAt && (!filter || Number(filter) === session.id);
}
function newKey() {
    const data = new Uint8Array(20);
    crypto.getRandomValues(data);
    return Array.from(data, (x)=>x.toString(16).padStart(2, '0')).join('');
}
function remember() {
    try {
        sessionStorage.setItem(participantStore, JSON.stringify({
            key: userKey,
            session
        }));
    } catch  {}
}
function restore() {
    let stored;
    try {
        stored = JSON.parse(sessionStorage.getItem(participantStore) || 'null');
    } catch  {}
    userKey = typeof stored?.key === 'string' && /^[a-f0-9]{32,100}$/.test(stored.key) ? stored.key : newKey();
    const s = stored?.session;
    if (Number.isSafeInteger(s?.id) && s.id > 0 && typeof s.token === 'string' && s.token.length) session = {
        id: s.id,
        token: s.token,
        generation: s.generation || null,
        submittedAt: s.submittedAt || null
    };
    remember();
}
async function request(path, body, bearer) {
    const ctrl = new AbortController();
    const timeout = setTimeout(()=>ctrl.abort(), 12000);
    try {
        const options = {
            signal: ctrl.signal,
            headers: {},
            cache: 'no-store',
            credentials: 'omit',
            referrerPolicy: 'no-referrer'
        };
        if (body !== undefined) {
            options.method = 'POST';
            options.headers = {
                'Content-Type': 'application/json'
            };
            options.body = JSON.stringify(body);
        }
        if (bearer) options.headers.Authorization = 'Bearer ' + bearer;
        const response = await fetch(apiBase + '/api/' + path, options);
        if (!response.ok) {
            const data = await response.json().catch(()=>({}));
            const err = new Error(data.error || 'Ошибка связи (HTTP ' + response.status + ')');
            err.status = response.status;
            throw err;
        }
        return await response.json();
    } finally{
        clearTimeout(timeout);
    }
}
async function join(profile = {}) {
    const data = await request('join', {
        room,
        joinKey: userKey,
        ...profile
    });
    if (!(Number.isSafeInteger(data.id) && data.id > 0 && typeof data.token === 'string' && data.token)) throw new Error('Сервер не выдал номер участника');
    const previousId = session?.id;
    session = {
        id: data.id,
        token: data.token,
        generation: data.generation || null,
        submittedAt: data.submittedAt || null
    };
    if (previousId && filter === String(previousId)) filter = String(session.id);
    remember();
}
function renderForm(force = false) {
    const p = myPoint(), signature = selected + ':' + (p ? p.c + ',' + p.v : '');
    if (force || signature !== formSignature) {
        byId('cost').value = p ? p.c : '';
        byId('value').value = p ? p.v : '';
        formSignature = signature;
    }
    byId('formCompany').textContent = companies[selected].name;
    const enabled = mayEdit();
    for (const id of [
        'cost',
        'value',
        'place'
    ])byId(id).disabled = !enabled;
    byId('reset').disabled = !enabled || !Object.keys(getOwn()?.points || {}).length;
    document.querySelectorAll('.company-choice').forEach((button)=>{
        button.setAttribute('aria-pressed', String(button.dataset.key === selected));
        button.disabled = !enabled;
    });
    svg.dataset.editable = String(enabled);
}
function renderPeople() {
    const ids = participants.map((x)=>x.id).join(',');
    const selection = byId('participantFilter');
    if (!participants.some((x)=>String(x.id) === filter)) filter = '';
    if (ids !== selection.dataset.ids) {
        selection.replaceChildren(new Option('Все участники', ''));
        for (const x of participants)selection.add(new Option('Участник ' + x.id, String(x.id)));
        selection.dataset.ids = ids;
    }
    selection.value = filter;
    const counts = participants.map((x)=>[
            x.id,
            Object.keys(x.points).length
        ]);
    const signature = JSON.stringify([
        counts,
        session?.id,
        filter
    ]);
    if (signature !== lastPeopleKey) {
        lastPeopleKey = signature;
        byId('participantsTitle').textContent = 'Участники · ' + participants.length;
        byId('peopleEmpty').hidden = participants.length > 0;
        const items = counts.map(([id, n])=>{
            const li = document.createElement('li'), t = document.createElement('span');
            li.append(document.createTextNode('Участник ' + id + (session?.id === id ? ' (вы)' : '')));
            t.textContent = n + ' из 3';
            li.append(t);
            return li;
        });
        byId('participants').replaceChildren(...items);
    }
    const participant = participants.find((x)=>String(x.id) === filter);
    const items = participant ? keys.map((k)=>{
        const pt = participant.points[k];
        const li = document.createElement('li');
        li.textContent = companies[k].name + ' · ' + (pt ? 'C = ' + pt.c + ', V = ' + pt.v : 'точка ещё не поставлена');
        return li;
    }) : [];
    byId('participantDetails').replaceChildren(...items);
}
function renderControls() {
    byId('identity').textContent = teacher ? 'Преподаватель' : session ? 'Участник ' + session.id : '';
    byId('submissionControls').hidden = teacher || !session;
    const complete = keys.every(k=>validPoint(getOwn()?.points[k]));
    byId('submitWork').hidden = !!session?.submittedAt;
    byId('submitWork').disabled = !complete || !mayEdit();
    byId('submissionStatus').textContent = session?.submittedAt ? 'Карта сдана ' + displayTime(session.submittedAt) + ' МСК' :
        complete ? 'После сдачи координаты будут зафиксированы' : 'Для сдачи поставьте три точки';

    renderPeople();
    renderForm();
    const count = Object.keys(getOwn()?.points || {}).length;
    byId('mapStatus').textContent = answerId ? 'Сохранённые координаты на момент сдачи' : teacher ? 'При совпадении позиций число внутри кружка показывает количество точек. Фильтр раскрывает ответ отдельного участника.' : filter && Number(filter) !== session?.id ? 'Вы смотрите чужую расстановку. Чтобы поставить свою точку, выберите «Все участники».' : 'Ваши точки: ' + count + ' из 3. На общей карте видны ответы всей группы.';
}
function setSelected(key) {
    selected = key;
    inspected = null;
    byId('pointInfo').textContent = '';
    renderForm(true);
    draw();
}
function setOffline(error) {
    if (error.status === 429) connection('offline', 'Слишком много запросов. Повторяем…');
    else if (error.status === 403) connection('offline', 'Сервис отклонил подключение');
    else connection('offline', 'Нет связи. Переподключение…');
}
async function sync() {
    if (!validRoom || answerId || reading || writing || (!teacher && !session)) return;
    reading = true;
    const snapshot = revision;
    try {
        let snapshotData = await request('state?room=' + encodeURIComponent(room));
        let data = safeParticipants(snapshotData.participants);
        if (snapshot !== revision || writing) return;
        const restarted = 'generation' in snapshotData && snapshotData.generation !== session?.generation;
        if (!teacher && session && (restarted || !data.some((p)=>p.id === session.id))) {
            await join();
            snapshotData = await request('state?room=' + encodeURIComponent(room));
            data = safeParticipants(snapshotData.participants);
            if ('generation' in snapshotData && snapshotData.generation !== session.generation) throw new Error('Комната открылась заново');
            if (snapshot !== revision || writing) return;
        }
        participants = data;
        connection('online', 'На связи');
    } catch (e) {
        if (snapshot === revision && !writing) {
            if (!teacher && [400, 401, 403, 404].includes(e.status)) forgetStudent();
            setOffline(e);
        }
    } finally{
        reading = false;
        renderControls();
        draw();
    }
}
async function writePoint(path, payload = {}) {
    if (!mayEdit()) return;
    writing = true;
    revision++;
    renderForm();
    notice('Передача ответа…');
    try {
        const send = ()=>request(path, {
                room,
                token: session.token,
                ...payload
            });
        let result;
        try {
            result = await send();
        } catch (e) {
            if (e.status === 409) await join();
            if (e.status !== 401) throw e;
            await join();
            result = await send();
        }
        if (result.ok !== true) throw new Error('Сервер не подтвердил изменение');
        let self = getOwn();
        if (!self) {
            self = {
                id: session.id,
                points: {}
            };
            participants.push(self);
            participants.sort((a, b)=>a.id - b.id);
        }
        if (path === 'reset') {
            self.points = {};
            inspected = null;
            byId('pointInfo').textContent = '';
            notice('Ваши точки сброшены');
        } else {
            self.points[payload.company] = {
                c: payload.c,
                v: payload.v
            };
            notice('Точка ' + companies[payload.company].name + ' отправлена');
        }
        connection('online', 'На связи');
    } catch (e) {
        if (!e.status || e.status >= 500 || e.status === 429) setOffline(e);
        notice(e.status ? e.message : 'Изменение не подтверждено. Проверьте соединение и повторите.', true);
    } finally{
        writing = false;
        renderControls();
        draw();
        void sync();
    }
}
function geometries() {
    const rect = svg.getBoundingClientRect();
    const width = Math.max(1, rect.width), height = Math.max(1, rect.height);
    const left = width < 420 ? 32 : 42, right = width - (width < 420 ? 14 : 22), top = 17, bottom = height - 28;
    return {
        width,
        height,
        left,
        right,
        top,
        bottom,
        x: (c)=>left + (100 - c) / 80 * (right - left),
        y: (v)=>bottom - (v - 5) / 140 * (bottom - top)
    };
}
function addLine(target, x1, y1, x2, y2, stroke, width = 1, dash = '') {
    const attrs = {
        x1,
        y1,
        x2,
        y2,
        stroke,
        'stroke-width': width
    };
    if (dash) attrs['stroke-dasharray'] = dash;
    target.append(makeTag('line', attrs));
}
function placeSector(group, x, y, lines, anchor = 'start') {
    const t = makeTag('text', {
        x,
        y,
        class: 'sector',
        'text-anchor': anchor,
        'pointer-events': 'none'
    });
    lines.forEach((s, i)=>t.append(makeTag('tspan', {
            x,
            dy: i ? '1.12em' : 0
        }, s)));
    group.append(t);
}
function getGroups() {
    const groups = new Map();
    for (const person of participants){
        if (filter && String(person.id) !== filter) continue;
        for (const key of keys){
            const overwrite = drag && drag.key === key && session?.id === person.id;
            const p = overwrite ? drag.current : person.points[key];
            if (!p) continue;
            const code = p.c + ',' + p.v;
            if (!groups.has(code)) groups.set(code, {
                c: p.c,
                v: p.v,
                members: []
            });
            groups.get(code).members.push({
                id: person.id,
                key
            });
        }
    }
    return groups;
}
function groupText(group) {
    const first = group.members.slice(0, 20).map((m)=>'Участник ' + m.id + ' · ' + companies[m.key].name);
    if (group.members.length > 20) first.push('ещё ' + (group.members.length - 20));
    return 'C = ' + group.c + ', V = ' + group.v + ' — ' + first.join(', ');
}
function drawPoint(root, g, d, groupsCount) {
    const own = d.members.find((m)=>m.id === session?.id && m.key === selected) || d.members.find((m)=>m.id === session?.id);
    const first = own || d.members[0];
    const x = g.x(d.c), y = g.y(d.v);
    const grouped = d.members.length > 1;
    const r = grouped ? 12 : 7;
    const group = makeTag('g', {
        class: 'company-marker',
        transform: 'translate(' + x + ' ' + y + ')',
        'data-key': first.key,
        'data-user': first.id,
        'data-count': d.members.length,
        'data-c': d.c,
        'data-v': d.v,
        'data-mine': !!own,
        role: 'img',
        'aria-label': groupText(d)
    });
    group.append(makeTag('title', {}, groupText(d)));
    group.append(makeTag('circle', {
        r: Math.max(14, r + 3),
        fill: 'transparent'
    }));
    if (own && own.key === selected) group.append(makeTag('circle', {
        r: r + 4,
        fill: 'none',
        stroke: '#27364b',
        'stroke-width': 1.4,
        'stroke-dasharray': '3 2'
    }));
    const distinct = keys.filter((k)=>d.members.some((m)=>m.key === k));
    if (distinct.length === 1) {
        group.append(makeTag('circle', {
            r,
            fill: companies[first.key].color,
            stroke: '#fff',
            'stroke-width': 1.5
        }));
    } else {
        distinct.forEach((k, i)=>{
            const a = -Math.PI / 2 + i * 2 * Math.PI / distinct.length, b = a + 2 * Math.PI / distinct.length;
            const path = 'M0 0 L' + r * Math.cos(a) + ' ' + r * Math.sin(a) + ' A' + r + ' ' + r + ' 0 0 1 ' + r * Math.cos(b) + ' ' + r * Math.sin(b) + ' Z';
            group.append(makeTag('path', {
                d: path,
                fill: companies[k].color
            }));
        });
        group.append(makeTag('circle', {
            r,
            fill: 'none',
            stroke: '#fff',
            'stroke-width': 1.5
        }));
    }
    if (grouped) {
        group.append(makeTag('text', {
            x: 0,
            y: .5,
            'dominant-baseline': 'central',
            'text-anchor': 'middle',
            fill: '#fff',
            'font-size': d.members.length < 100 ? 12 : 9,
            'font-weight': 760,
            'pointer-events': 'none'
        }, d.members.length));
    } else if (filter || own || groupsCount <= 5) {
        const text = companies[first.key].name;
        const labelWidth = text.length * 7 + 6, above = y < g.top + 12 ? 13 : -12;
        const toLeft = x + labelWidth + 12 > g.right;
        const tx = toLeft ? -11 : 11, ty = y + above > g.bottom ? -13 : above;
        group.append(makeTag('text', {
            x: tx,
            y: ty,
            class: 'point-label',
            'text-anchor': toLeft ? 'end' : 'start',
            fill: companies[first.key].color
        }, text));
    }
    root.append(group);
}
function draw() {
    if (!svg.isConnected) return;
    const g = geometries();
    view = g;
    svg.setAttribute('viewBox', '0 0 ' + g.width + ' ' + g.height);
    for (const k of [
        'left',
        'right',
        'top',
        'bottom'
    ])svg.dataset[k] = String(g[k]);
    const back = makeTag('g', {
        'pointer-events': 'none'
    });
    const region = makeTag('rect', {
        x: g.left,
        y: g.top,
        width: g.right - g.left,
        height: g.bottom - g.top,
        fill: '#fff'
    });
    back.append(region);
    for (const c of [
        90,
        40
    ])addLine(back, g.x(c), g.top, g.x(c), g.bottom, '#e1eaf2');
    for (const v of [
        125,
        75,
        65
    ])addLine(back, g.left, g.y(v), g.right, g.y(v), '#e1eaf2');
    for (const [c, v] of [
        [
            73,
            145
        ],
        [
            41,
            145
        ],
        [
            20,
            92
        ]
    ])addLine(back, g.left, g.bottom, g.x(c), g.y(v), '#9baabb', 1.25, '4 4');
    addLine(back, g.left, g.top, g.left, g.bottom, '#46637c', 1.4);
    addLine(back, g.left, g.bottom, g.right, g.bottom, '#46637c', 1.4);
    const xs = g.width < 370 ? [
        100,
        90,
        70,
        50,
        40,
        20
    ] : [
        100,
        90,
        80,
        70,
        60,
        50,
        40,
        30,
        20
    ];
    for (const c of xs){
        addLine(back, g.x(c), g.bottom, g.x(c), g.bottom + 4, '#46637c');
        back.append(makeTag('text', {
            x: g.x(c),
            y: g.bottom + 17,
            class: 'tick',
            'text-anchor': 'middle'
        }, c));
    }
    const ys = [
        5,
        25,
        45,
        65,
        75,
        95,
        125,
        145
    ];
    for (const v of ys){
        addLine(back, g.left - 4, g.y(v), g.left, g.y(v), '#46637c');
        back.append(makeTag('text', {
            x: g.left - 7,
            y: g.y(v) + 4,
            class: 'tick',
            'text-anchor': 'end'
        }, v));
    }
    placeSector(back, g.x(98), g.y(115), g.width < 465 ? [
        'Лидер',
        'клиентского',
        'опыта'
    ] : [
        'Лидер клиентского',
        'опыта'
    ]);
    placeSector(back, g.x(65), g.y(132), g.width < 465 ? [
        'Лидер',
        'продукта'
    ] : [
        'Лидер продукта'
    ]);
    placeSector(back, g.x(50), g.y(91), [
        'Микс'
    ]);
    placeSector(back, g.x(47), g.y(32), g.width < 465 ? [
        'Лидер',
        'издержек'
    ] : [
        'Лидер издержек'
    ]);
    const marks = makeTag('g', {
        'data-layer': 'placements'
    });
    const groups = getGroups();
    for (const item of groups.values())drawPoint(marks, g, item, groups.size);
    svg.replaceChildren(back, marks);
    if (inspected) {
        const group = groups.get(inspected);
        byId('pointInfo').textContent = group ? groupText(group) : '';
        if (!group) inspected = null;
    }
}
function coordinates(event, clamped) {
    const rect = svg.getBoundingClientRect();
    const g = view || geometries();
    const x = (event.clientX - rect.left) * g.width / rect.width, y = (event.clientY - rect.top) * g.height / rect.height;
    if (!clamped && (x < g.left || x > g.right || y < g.top || y > g.bottom)) return null;
    return {
        c: clamp(Math.round(100 - (x - g.left) / (g.right - g.left) * 80), 20, 100),
        v: clamp(Math.round(5 + (g.bottom - y) / (g.bottom - g.top) * 140), 5, 145)
    };
}
function displayTime(value) {
    return clock.format(new Date(value));
}
function setDiscipline(name) {
    byId('disciplineLabel').textContent = name || 'Практикум';
    document.title = name ? name + ' · Карта позиционирования' : 'Карта позиционирования';
}
function showSections() {
    const privateView = teacher && !!adminToken;
    const showStudent = !teacher && !!session && !recovering;
    byId('loginPanel').hidden = !teacher || privateView;
    byId('enrollPanel').hidden = teacher || showStudent;
    byId('enrollForm').hidden = !config?.configured || recovering;
    byId('enrollInfo').textContent = recovering ? 'Восстанавливаем вашу работу…' :
        config?.configured ? 'ФИО и группа будут указаны в журнале преподавателя. На общей карте виден ваш номер участника.' :
        config ? 'Преподаватель ещё не задал дисциплину и группы для этой комнаты.' : 'Загружаем настройки занятия…';
    byId('adminPanel').hidden = !privateView || !!answerId;
    byId('answerPanel').hidden = !privateView || !answerId || !answerLoaded;
    byId('mapLayout').hidden = !(showStudent || (privateView && (!answerId || answerLoaded)));
    byId('logOut').hidden = !privateView;
    byId('share').hidden = !privateView || !!answerId || !config?.configured;
    byId('backToRoom').hidden = !privateView || !answerId;
}
function forgetStudent() {
    session = null;
    recovering = false;
    participants = [];
    filter = '';
    remember();
    showSections();
}
function applyConfig(data) {
    const changed = !config || config.discipline !== data.discipline ||
        JSON.stringify(config.groups) !== JSON.stringify(data.groups);
    config = data;
    setDiscipline(data.discipline);
    if (changed) {
        const select = byId('groupSelect');
        const selectedGroup = select.value;
        select.replaceChildren(new Option('Выберите группу', ''));
        for (const group of data.groups || []) select.add(new Option(group, group));
        if ((data.groups || []).includes(selectedGroup)) select.value = selectedGroup;
        if (!teacher || byId('settingsForm').dataset.dirty !== 'yes') {
            byId('discipline').value = data.discipline || '';
            byId('groupList').value = (data.groups || []).join('\n');
        }
        if (teacher && !data.configured) byId('settingsBox').open = true;
    }
    showSections();
}
function describeError(error) {
    return error.status ? error.message : 'Не удалось связаться с сервером. Проверьте соединение и повторите.';
}
function setTeacherToken(token) {
    try {
        if (token) sessionStorage.setItem(adminStore, token);
        else sessionStorage.removeItem(adminStore);
    } catch {}
    adminToken = token;
    journalTime = answerTime = 0;
    answerLoaded = false;
    byId('journalRows').replaceChildren();
    byId('journalTable').hidden = true;
    byId('journalMsg').textContent = '';
    byId('pageMsg').textContent = '';
    byId('answerName').textContent = '';
    byId('answerMeta').textContent = '';
    if (!token) {
        participants = []; filter = ''; inspected = null;
        byId('pointInfo').textContent = '';
        byId('settingsMsg').textContent = '';
        byId('settingsForm').dataset.dirty = '';
        config = null; configTime = 0;
        setDiscipline('');
        renderControls(); draw();
        connection('pending', 'Требуется вход');
    }
    showSections();
}
async function privateRequest(path, body) {
    const token = adminToken;
    if (!token) throw new Error('Войдите как преподаватель');
    try {
        const data = await request('admin/' + path, body, token);
        if (token !== adminToken) throw new Error('Сеанс завершён');
        return data;
    } catch (e) {
        if (e.status === 401 && adminToken === token) {
            setTeacherToken('');
            byId('loginMsg').textContent = 'Срок входа истёк. Введите пароль ещё раз.';
        }
        throw e;
    }
}
async function refreshJournal() {
    if (!adminToken || answerId || journalLoading) return;
    journalLoading = true;
    try {
        const {submissions} = await privateRequest('journal');
        const rows = submissions.map(record=>{
            const tr = document.createElement('tr');
            for (const value of [record.fullName, record.group, record.discipline, displayTime(record.submittedAt)]) {
                const td = document.createElement('td');
                td.textContent = value; tr.append(td);
            }
            const td = document.createElement('td'), link = document.createElement('a');
            const url = new URL(roomURL(true));
            url.searchParams.set('room', record.room);
            url.searchParams.set('answer', record.submissionId);
            link.href = url.href;
            link.textContent = 'Открыть карту';
            td.append(link); tr.append(td);
            return tr;
        });
        byId('journalRows').replaceChildren(...rows);
        byId('journalTable').hidden = !rows.length;
        byId('journalMsg').textContent = rows.length ? '' : 'Сданных работ пока нет';
        journalTime = Date.now();
    } catch (e) {
        if (adminToken) byId('journalMsg').textContent = describeError(e);
    } finally { journalLoading = false; }
}
async function loadAnswer() {
    const entry = await privateRequest('answer?id=' + encodeURIComponent(answerId));
    participants = safeParticipants([{id: entry.participantId, points: entry.points}]);
    filter = String(entry.participantId);
    setDiscipline(entry.discipline);
    byId('roomName').textContent = entry.room;
    byId('answerName').textContent = entry.fullName;
    byId('answerMeta').textContent = 'Группа ' + entry.group + ' · Сдано ' + displayTime(entry.submittedAt) + ' МСК';
    byId('intro').textContent = 'Индивидуальная карта на момент сдачи работы';
    byId('mapTitle').textContent = 'Сданная карта';
    byId('participantFilter').closest('label').hidden = true;
    byId('participants').hidden = true;
    const back = new URL(roomURL(true));
    back.searchParams.set('room', entry.room);
    back.hash = 'journal';
    byId('backToRoom').href = back.href;
    answerLoaded = true;
    answerTime = Date.now();
    showSections();
    renderControls(); draw();
    byId('participantsTitle').textContent = 'Координаты студента';
    connection('online', 'Работа сдана');
}
async function tick() {
    if (!validRoom || loadingTick) return;
    if (teacher && !adminToken) { connection('pending', 'Требуется вход'); return; }
    loadingTick = true;
    try {
        if (answerId) {
            if (!answerLoaded || Date.now() - answerTime > 60000) await loadAnswer();
        } else {
            if (!config || Date.now() - configTime > 10000) {
                const data = await request('config?room=' + encodeURIComponent(room));
                applyConfig(data); configTime = Date.now();
            }
            if (recovering && !config.configured) forgetStudent();
            if (recovering && config.configured) {
                try { await join(); }
                catch (e) {
                    if (![400, 401, 403, 404].includes(e.status)) throw e;
                    forgetStudent();
                }
                recovering = false; showSections();
            }
            if (!teacher && !session) connection('online', 'На связи');
            else await sync();
            if (teacher && byId('journalBox').open && Date.now() - journalTime > 8000) await refreshJournal();
        }
        byId('pageMsg').textContent = '';
    } catch (e) {
        if (!teacher || adminToken) {
            byId('pageMsg').textContent = describeError(e);
            setOffline(e);
        }
    } finally { loadingTick = false; }
}
byId('loginForm').addEventListener('submit', async event=>{
    event.preventDefault();
    const button = byId('loginForm').querySelector('button');
    if (button.disabled) return;
    button.disabled = true;
    byId('loginMsg').textContent = '';
    try {
        const result = await request('admin/login', {password: byId('password').value});
        setTeacherToken(result.token);
        byId('password').value = '';
        await tick();
    } catch (e) { byId('loginMsg').textContent = describeError(e); }
    finally { button.disabled = false; }
});
byId('logOut').addEventListener('click', ()=>setTeacherToken(''));
byId('settingsForm').addEventListener('input', ()=>{ byId('settingsForm').dataset.dirty = 'yes'; });
byId('settingsForm').addEventListener('submit', async event=>{
    event.preventDefault();
    const button = byId('settingsForm').querySelector('button');
    if (button.disabled) return;
    button.disabled = true;
    byId('settingsMsg').textContent = '';
    const discipline = byId('discipline').value.trim();
    const groups = byId('groupList').value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
    try {
        const data = await privateRequest('config', {room, discipline, groups});
        byId('settingsForm').dataset.dirty = '';
        applyConfig(data); configTime = Date.now();
        byId('settingsMsg').textContent = 'Сохранено. Можно отправить ссылку студентам.';
    } catch (e) { byId('settingsMsg').textContent = describeError(e); }
    finally { button.disabled = false; }
});
byId('journalBox').addEventListener('toggle', ()=>{ if (byId('journalBox').open) void refreshJournal(); });
byId('refreshJournal').addEventListener('click', ()=>void refreshJournal());
byId('enrollForm').addEventListener('submit', async event=>{
    event.preventDefault();
    const button = byId('enrollForm').querySelector('button');
    if (button.disabled || !config?.configured) return;
    button.disabled = true;
    byId('enrollMsg').textContent = '';
    try {
        await join({fullName: byId('fullName').value.trim(), group: byId('groupSelect').value});
        byId('fullName').value = '';
        showSections(); await sync();
    } catch (e) { byId('enrollMsg').textContent = describeError(e); }
    finally { button.disabled = false; }
});
byId('submitWork').addEventListener('click', async ()=>{
    if (!mayEdit() || !keys.every(k=>validPoint(getOwn()?.points[k]))) return;
    if (!confirm('Сдать карту преподавателю? После сдачи координаты будут зафиксированы.')) return;
    writing = true; revision++; renderControls();
    try {
        const result = await request('submit', {room, token: session.token});
        session.submittedAt = result.submittedAt;
        remember();
        notice('Работа появилась в журнале преподавателя.');
    } catch (e) { notice(describeError(e), true); }
    finally { writing = false; renderControls(); void sync(); }
});

function initialize() {
    byId('roomName').textContent = room;
    byId('teacherLink').href = roomURL(true);
    byId('teacherLink').hidden = teacher;
    byId('backToRoom').href = roomURL(true) + '#journal';
    if (teacher) {
        try { adminToken = sessionStorage.getItem(adminStore) || ''; } catch {}
        byId('journalBox').open = location.hash === '#journal';
    }
    if (teacher) {
        byId('intro').textContent = 'Наблюдайте за общей картой или выберите участника для разбора его ответа.';
        byId('editPanel').hidden = true;
        byId('companyBar').hidden = true;
    } else if (validRoom) {
        restore();
        recovering = !!session;
    }
    for (const k of keys){
        const company = companies[k];
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'company-choice';
        b.dataset.key = k;
        b.style.setProperty('--tone', company.color);
        b.style.setProperty('--tint', company.tint);
        const sw = document.createElement('i');
        sw.className = 'swatch';
        sw.setAttribute('aria-hidden', 'true');
        b.append(sw, document.createTextNode(company.name));
        b.addEventListener('click', ()=>setSelected(k));
        byId('choices').append(b);
        const row = document.createElement('tr');
        const name = document.createElement('td'), chip = sw.cloneNode();
        chip.style.setProperty('--tone', company.color);
        name.append(chip, document.createTextNode(company.name));
        const cost = document.createElement('td'), val = document.createElement('td');
        cost.textContent = String(company.cost);
        val.textContent = String(company.value);
        row.append(name, cost, val);
        byId('dataRows').append(row);
    }
    renderControls();
    draw();
    if (!validRoom) {
        connection('offline', 'Некорректный адрес');
        byId('identity').textContent = '';
        byId('pageMsg').textContent = 'Имя комнаты должно содержать от 1 до 48 латинских букв, цифр, знаков «-» или «_». Проверьте ссылку преподавателя.';
        return;
    }
    showSections();
    void tick();
    pollTimer = setInterval(()=>{ if (!document.hidden) void tick(); }, 2300);
}
byId('participantFilter').addEventListener('change', (e)=>{
    filter = e.target.value;
    inspected = null;
    byId('pointInfo').textContent = '';
    renderControls();
    draw();
});
byId('pointForm').addEventListener('submit', (e)=>{
    e.preventDefault();
    const p = {
        c: byId('cost').valueAsNumber,
        v: byId('value').valueAsNumber
    };
    if (validPoint(p)) void writePoint('point', {
        company: selected,
        ...p
    });
});
byId('reset').addEventListener('click', ()=>{
    if (mayEdit() && confirm('Сбросить размещение всех трёх ваших компаний?')) void writePoint('reset');
});
byId('share').addEventListener('click', async ()=>{
    const text = roomURL(false);
    try {
        await navigator.clipboard.writeText(text);
        notice('Ссылка на эту комнату скопирована');
    } catch  {
        byId('shareFallback').hidden = false;
        byId('roomUrl').value = text;
        byId('roomUrl').focus();
        byId('roomUrl').select();
        notice('Ссылка готова для копирования');
    }
});
svg.addEventListener('pointerdown', (event)=>{
    if (event.button !== 0 || drag || !view || !event.isPrimary) return;
    const target = event.target.closest('.company-marker');
    if (!mayEdit()) {
        if (target) {
            inspected = target.dataset.c + ',' + target.dataset.v;
            draw();
        }
        return;
    }
    const p = coordinates(event, !!target);
    if (!p) return;
    const key = target?.dataset.mine === 'true' ? target.dataset.key : selected;
    let start = p;
    if (target?.dataset.mine === 'true') start = {
        c: Number(target.dataset.c),
        v: Number(target.dataset.v)
    };
    if (key !== selected) setSelected(key);
    drag = {
        id: event.pointerId,
        key,
        current: start,
        startPoint: start,
        startClick: p
    };
    svg.focus({
        preventScroll: true
    });
    svg.setPointerCapture(event.pointerId);
    svg.classList.add('dragging');
    event.preventDefault();
    draw();
});
function dragLocation(event) {
    const p = coordinates(event, true);
    return {
        c: clamp(drag.startPoint.c + p.c - drag.startClick.c, 20, 100),
        v: clamp(drag.startPoint.v + p.v - drag.startClick.v, 5, 145)
    };
}
svg.addEventListener('pointermove', (event)=>{
    if (!drag || drag.id !== event.pointerId) return;
    drag.current = dragLocation(event);
    byId('mapStatus').textContent = companies[drag.key].name + ' · C = ' + drag.current.c + ', V = ' + drag.current.v;
    draw();
});
function endDrag(event, complete) {
    if (!drag || drag.id !== event.pointerId) return;
    const key = drag.key, p = complete ? dragLocation(event) : null;
    drag = null;
    svg.classList.remove('dragging');
    if (svg.hasPointerCapture(event.pointerId)) svg.releasePointerCapture(event.pointerId);
    renderControls();
    draw();
    if (complete && p && mayEdit()) void writePoint('point', {
        company: key,
        ...p
    });
}
svg.addEventListener('pointerup', (e)=>endDrag(e, true));
svg.addEventListener('pointercancel', (e)=>endDrag(e, false));
svg.addEventListener('lostpointercapture', (e)=>endDrag(e, false));
svg.addEventListener('keydown', (e)=>{
    if (!mayEdit() || drag || ![
        'ArrowLeft',
        'ArrowRight',
        'ArrowUp',
        'ArrowDown'
    ].includes(e.key)) return;
    e.preventDefault();
    const p = myPoint();
    if (!p) {
        notice('Сначала поставьте точку на карте или введите координаты в форме.');
        return;
    }
    const step = e.shiftKey ? 5 : 1, c = clamp(p.c + (e.key === 'ArrowLeft' ? step : e.key === 'ArrowRight' ? -step : 0), 20, 100), v = clamp(p.v + (e.key === 'ArrowUp' ? step : e.key === 'ArrowDown' ? -step : 0), 5, 145);
    if (c !== p.c || v !== p.v) void writePoint('point', {
        company: selected,
        c,
        v
    });
});
if ('ResizeObserver' in window) new ResizeObserver(()=>draw()).observe(svg);
else window.addEventListener('resize', draw);
window.addEventListener('online', ()=>void tick());
document.addEventListener('visibilitychange', ()=>{
    if (!document.hidden) void tick();
});
initialize();
  </script>
  </body>
</html>
'''


if __name__ == "__main__":
    main()
