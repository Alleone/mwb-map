"""Настройки занятий, черновики студентов и журнал сданных карт."""

import hashlib
import json
import re
import secrets
import sqlite3
import threading
import unicodedata
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


_ROOM = re.compile(r"[A-Za-z0-9_-]{1,48}")
_KEY = re.compile(r"[A-Za-z0-9_-]{32,128}")
_TOKEN = re.compile(r"[a-f0-9]{64}")
_SUBMISSION = re.compile(r"[a-f0-9]{32}")
_COMPANIES = {"mwb", "des", "wagen"}
_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS mwb_rooms (
        room TEXT PRIMARY KEY,
        discipline TEXT NOT NULL,
        group_list TEXT NOT NULL,
        generation TEXT NOT NULL,
        last_number INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mwb_members (
        room TEXT NOT NULL REFERENCES mwb_rooms(room),
        number INTEGER NOT NULL,
        join_hash TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        full_name TEXT NOT NULL,
        group_name TEXT NOT NULL,
        points TEXT NOT NULL DEFAULT '{}',
        submission_id TEXT UNIQUE,
        submitted_at TEXT,
        submitted_discipline TEXT,
        PRIMARY KEY (room, number),
        UNIQUE (room, join_hash),
        UNIQUE (room, token_hash)
    )
    """,
    "CREATE INDEX IF NOT EXISTS mwb_submitted_idx ON mwb_members(submitted_at)",
)
_JOURNAL_FIELDS = """
    SELECT submission_id, room, submitted_discipline, full_name, group_name,
           submitted_at, number
    FROM mwb_members
"""


def _digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _room_name(value):
    if not isinstance(value, str) or not _ROOM.fullmatch(value):
        raise ApiError(400, "Проверьте название комнаты")
    return value


def _label(value, limit, field):
    if not isinstance(value, str):
        raise ApiError(400, "Заполните поле «" + field + "»")
    value = unicodedata.normalize("NFC", value.strip())
    if not value or len(value) > limit or any(unicodedata.category(c) in {"Cc", "Cs"} for c in value):
        raise ApiError(400, f"Проверьте поле «{field}» (от 1 до {limit} символов)")
    return value


def _valid_point(point):
    if not isinstance(point, dict):
        return False
    c, v = point.get("c"), point.get("v")
    return type(c) is int and type(v) is int and 20 <= c <= 100 and 5 <= v <= 145


def _journal_entry(row):
    return dict(zip(
        ("submissionId", "room", "discipline", "fullName", "group", "submittedAt", "participantId"),
        row,
    ))


class Records:
    """Один экземпляр на HTTP-сервер. Каждая операция выполняется в транзакции."""

    def __init__(self, database_url=None, sqlite_path=None):
        self.pool = None
        self.sqlite = None
        self.lock = threading.Lock()
        if database_url:
            try:
                from psycopg import OperationalError
                from psycopg_pool import ConnectionPool, PoolTimeout
            except ImportError:
                raise RuntimeError("Для PostgreSQL установите psycopg[binary,pool]") from None
            self.db_errors = (OperationalError, PoolTimeout)
            self.pool = ConnectionPool(
                database_url, min_size=0, max_size=6, max_idle=90, timeout=12,
                kwargs={"connect_timeout": 8}, open=True,
            )
        else:
            db_path = str(sqlite_path or Path.cwd() / "mwb-records.sqlite3")
            self.sqlite = sqlite3.connect(
                db_path, timeout=12, isolation_level=None, check_same_thread=False,
            )
            self.sqlite.execute("PRAGMA journal_mode=WAL")
            self.sqlite.execute("PRAGMA foreign_keys=ON")
            self.db_errors = (sqlite3.OperationalError,)

        try:
            with self._transaction(write=True) as conn:
                if self.pool:
                    # Одновременный запуск двух экземпляров при обновлении Render.
                    self._run(conn, "SELECT pg_advisory_xact_lock(614893572)")
                for statement in _SCHEMA:
                    self._run(conn, statement)
        except Exception:
            self.close()
            raise

    def close(self):
        if self.pool is not None:
            self.pool.close()
        if self.sqlite is not None:
            self.sqlite.close()

    @contextmanager
    def _transaction(self, write=False):
        try:
            if self.pool is not None:
                with self.pool.connection() as conn:
                    yield conn
            else:
                with self.lock:
                    with self.sqlite:
                        self.sqlite.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                        yield self.sqlite
        except self.db_errors:
            raise ApiError(503, "База данных временно недоступна. Повторите запрос") from None

    def _run(self, conn, sql, args=()):
        if self.pool is not None:
            sql = sql.replace("?", "%s")
        return conn.execute(sql, args)

    def _lock_row(self):
        return " FOR UPDATE" if self.pool is not None else ""

    def config(self, room):
        room = _room_name(room)
        with self._transaction() as conn:
            row = self._run(conn, "SELECT discipline, group_list FROM mwb_rooms WHERE room=?", (room,)).fetchone()
        if row is None:
            return {"configured": False, "discipline": "", "groups": []}
        return {"configured": True, "discipline": row[0], "groups": json.loads(row[1])}

    def configure(self, room, discipline, groups):
        room = _room_name(room)
        discipline = _label(discipline, 160, "Дисциплина")
        if not isinstance(groups, list) or not 1 <= len(groups) <= 80:
            raise ApiError(400, "Укажите от 1 до 80 групп")
        groups = list(dict.fromkeys(_label(g, 64, "Группа") for g in groups))
        with self._transaction(write=True) as conn:
            self._run(conn, """
                INSERT INTO mwb_rooms(room, discipline, group_list, generation) VALUES (?, ?, ?, ?)
                ON CONFLICT(room) DO UPDATE SET discipline=excluded.discipline, group_list=excluded.group_list
            """, (room, discipline, json.dumps(groups, ensure_ascii=False), secrets.token_hex(16)))
        return {"configured": True, "discipline": discipline, "groups": groups}

    def join(self, room, join_key, full_name=None, group=None):
        room = _room_name(room)
        if not isinstance(join_key, str) or not _KEY.fullmatch(join_key):
            raise ApiError(400, "Обновите страницу для получения ключа участника")
        # Разные пространства хеширования для входа и записи. Секреты в базу не попадают.
        join_hash = _digest("mwb-join\0" + room + "\0" + join_key)
        token = _digest("mwb-write\0" + room + "\0" + join_key)
        with self._transaction(write=True) as conn:
            lesson = self._run(conn, "SELECT group_list, generation, last_number FROM mwb_rooms WHERE room=?"
                               + self._lock_row(), (room,)).fetchone()
            if lesson is None:
                raise ApiError(409, "Преподаватель ещё не настроил занятие")
            groups, generation, last_number = lesson
            member = self._run(conn, """
                SELECT number, submitted_at, submission_id FROM mwb_members WHERE room=? AND join_hash=?
            """, (room, join_hash)).fetchone()
            if member is None:
                full_name = _label(full_name, 160, "ФИО")
                group = _label(group, 64, "Группа")
                if group not in json.loads(groups):
                    raise ApiError(400, "Выберите группу из списка преподавателя")
                if last_number >= 200:
                    raise ApiError(409, "В этой комнате достигнут лимит в 200 участников")
                number = last_number + 1
                self._run(conn, "UPDATE mwb_rooms SET last_number=? WHERE room=?", (number, room))
                self._run(conn, """
                    INSERT INTO mwb_members(room, number, join_hash, token_hash, full_name, group_name)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (room, number, join_hash, _digest(token), full_name, group))
                member = (number, None, None)
        return {"id": member[0], "token": token, "generation": generation,
                "submittedAt": member[1], "submissionId": member[2]}

    def snapshot(self, room):
        room = _room_name(room)
        with self._transaction() as conn:
            # Одним запросом читаем поколение и точки. Пустая настроенная комната также имеет поколение.
            rows = self._run(conn, """
                SELECT r.generation, m.number, m.points FROM mwb_rooms r
                LEFT JOIN mwb_members m ON m.room=r.room WHERE r.room=? ORDER BY m.number
            """, (room,)).fetchall()
        return {
            "generation": rows[0][0] if rows else None,
            "participants": [{"id": number, "points": json.loads(points)}
                             for _, number, points in rows if number is not None],
        }

    def _member_for_write(self, conn, room, token):
        if isinstance(token, str) and _TOKEN.fullmatch(token):
            row = self._run(conn, """
                SELECT number, points, submitted_at, submission_id FROM mwb_members
                WHERE room=? AND token_hash=?
            """ + self._lock_row(), (room, _digest(token))).fetchone()
            if row:
                return row
        raise ApiError(401, "Требуется ключ участника этого занятия")

    def change(self, room, token, company=None, point=None):
        room = _room_name(room)
        if company is not None and (not isinstance(company, str) or company not in _COMPANIES or not _valid_point(point)):
            raise ApiError(400, "Проверьте производителя и координаты точки")
        with self._transaction(write=True) as conn:
            number, stored_points, submitted, _ = self._member_for_write(conn, room, token)
            if submitted:
                raise ApiError(409, "Работа уже сдана. Координаты зафиксированы")
            points = {}
            if company is not None:
                points = json.loads(stored_points)
                points[company] = {"c": point["c"], "v": point["v"]}
            self._run(conn, "UPDATE mwb_members SET points=? WHERE room=? AND number=?",
                      (json.dumps(points, separators=(",", ":")), room, number))
        return {"ok": True}

    def submit(self, room, token):
        room = _room_name(room)
        with self._transaction(write=True) as conn:
            number, stored_points, submitted_at, submission_id = self._member_for_write(conn, room, token)
            if submission_id is None:
                points = json.loads(stored_points)
                if set(points) != _COMPANIES or not all(_valid_point(p) for p in points.values()):
                    raise ApiError(409, "Для сдачи работы поставьте все три точки")
                submission_id = secrets.token_hex(16)
                submitted_at = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
                self._run(conn, """
                    UPDATE mwb_members SET submitted_at=?, submission_id=?,
                        submitted_discipline=(SELECT discipline FROM mwb_rooms WHERE room=?)
                    WHERE room=? AND number=?
                """, (submitted_at, submission_id, room, room, number))
        return {"submissionId": submission_id, "submittedAt": submitted_at}

    def journal(self, room=None):
        condition = " WHERE submitted_at IS NOT NULL"
        args = ()
        if room is not None:
            condition += " AND room=?"
            args = (_room_name(room),)
        with self._transaction() as conn:
            rows = self._run(conn, _JOURNAL_FIELDS + condition + " ORDER BY submitted_at DESC, submission_id", args)
            return {"submissions": [_journal_entry(row) for row in rows]}

    def answer(self, submission_id):
        if not isinstance(submission_id, str) or not _SUBMISSION.fullmatch(submission_id):
            raise ApiError(404, "Сданная карта не найдена")
        with self._transaction() as conn:
            row = self._run(conn, """
                SELECT submission_id, room, submitted_discipline, full_name, group_name,
                       submitted_at, number, points FROM mwb_members WHERE submission_id=?
            """, (submission_id,)).fetchone()
        if row is None:
            raise ApiError(404, "Сданная карта не найдена")
        return {**_journal_entry(row[:7]), "points": json.loads(row[7])}
