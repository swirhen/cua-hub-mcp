"""SQLite ストア（マシン一覧・トークン・監査ログ）。"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hashlib
import json
import re
import secrets
import sqlite3

MAX_OWNER = 50
MAX_NOTE = 200
MAX_SECRET = 256
AUDIT_RETENTION_DAYS = 180
MACHINE_NAME_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$')


class StoreError(Exception):
    pass


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _token_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode('utf-8')).hexdigest()


def _validate_machine_name(name: str) -> str:
    name = name.strip()
    if not MACHINE_NAME_RE.match(name):
        raise StoreError('マシン名は英数字で始まり、英数字・._- のみ 1〜64 文字にしてください')
    return name


def _validate_url(url: str) -> str:
    url = url.strip().rstrip('/')
    if not (url.startswith('http://') or url.startswith('https://')) or len(url) > 300:
        raise StoreError('URL は http:// または https:// で始めてください')
    return url


def _validate_note(note: str) -> str:
    note = note.strip()
    if len(note) > MAX_NOTE:
        raise StoreError(f'メモは {MAX_NOTE} 文字以内にしてください')
    return note


def _parse_allowed_machines(raw: str | None) -> list[str] | None:
    if raw is None:
        return None
    try:
        val = json.loads(raw)
    except ValueError:
        return None
    if val is None or val == ['*']:
        return None
    if isinstance(val, list):
        return [str(x) for x in val]
    return None


def _normalize_allowed_machines(allowed: list[str] | None) -> str | None:
    if allowed is None:
        return None
    cleaned = []
    for item in allowed:
        if not isinstance(item, str):
            raise StoreError('allowed_machines は文字列の配列で指定してください')
        s = item.strip()
        if not s:
            continue
        if s == '*':
            return None
        _validate_machine_name(s)
        if s not in cleaned:
            cleaned.append(s)
    return json.dumps(cleaned, ensure_ascii=False)


class HubStore:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA foreign_keys=ON')
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                '''
                CREATE TABLE IF NOT EXISTS machines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    url TEXT NOT NULL,
                    secret TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    token_secret TEXT NOT NULL,
                    allowed_machines TEXT,
                    read_only INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    last_used_at TEXT
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    remote_ip TEXT NOT NULL,
                    token_id INTEGER,
                    token_owner TEXT,
                    machine TEXT,
                    tool TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    summary TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_machine ON audit_logs(machine);
                '''
            )

    # ---- マシン管理 ----
    def list_machines(self, only_enabled: bool = False) -> list[dict]:
        sql = 'SELECT id, name, url, enabled, note, created_at FROM machines'
        if only_enabled:
            sql += ' WHERE enabled = 1'
        sql += ' ORDER BY id ASC'
        with self._connect() as conn:
            rows = conn.execute(sql).fetchall()
        return [
            {
                'id': r['id'],
                'name': r['name'],
                'url': r['url'],
                'enabled': bool(r['enabled']),
                'note': r['note'],
                'created_at': r['created_at'],
            }
            for r in rows
        ]

    def get_machine_by_name(self, name: str) -> dict | None:
        with self._connect() as conn:
            r = conn.execute(
                'SELECT id, name, url, secret, enabled, note, created_at FROM machines WHERE name = ?',
                (name,),
            ).fetchone()
        if r is None:
            return None
        return {
            'id': r['id'],
            'name': r['name'],
            'url': r['url'],
            'secret': r['secret'],
            'enabled': bool(r['enabled']),
            'note': r['note'],
            'created_at': r['created_at'],
        }

    def add_machine(self, name: str, url: str, secret: str, note: str = '') -> dict:
        name = _validate_machine_name(name)
        url = _validate_url(url)
        secret = secret.strip()
        if not secret or len(secret) > MAX_SECRET:
            raise StoreError(f'シークレットは 1〜{MAX_SECRET} 文字で指定してください')
        note = _validate_note(note)
        now = _now_iso()
        try:
            with self._connect() as conn:
                cur = conn.execute(
                    'INSERT INTO machines (name, url, secret, enabled, note, created_at) VALUES (?, ?, ?, 1, ?, ?)',
                    (name, url, secret, note, now),
                )
                mid = cur.lastrowid
        except sqlite3.IntegrityError:
            raise StoreError(f'マシン名 "{name}" はすでに登録されています') from None
        return {'id': mid, 'name': name, 'url': url, 'enabled': True, 'note': note, 'created_at': now}

    def update_machine(self, machine_id: int, *, enabled: bool | None = None, url: str | None = None,
                       secret: str | None = None, note: str | None = None) -> dict:
        with self._connect() as conn:
            row = conn.execute('SELECT * FROM machines WHERE id = ?', (machine_id,)).fetchone()
            if row is None:
                raise StoreError('指定されたマシンが見つかりません')
            new_enabled = int(enabled) if enabled is not None else row['enabled']
            new_url = _validate_url(url) if url is not None else row['url']
            new_secret = secret.strip() if secret is not None else row['secret']
            if not new_secret or len(new_secret) > MAX_SECRET:
                raise StoreError(f'シークレットは 1〜{MAX_SECRET} 文字で指定してください')
            new_note = _validate_note(note) if note is not None else row['note']
            conn.execute(
                'UPDATE machines SET enabled = ?, url = ?, secret = ?, note = ? WHERE id = ?',
                (new_enabled, new_url, new_secret, new_note, machine_id),
            )
            return {
                'id': row['id'],
                'name': row['name'],
                'url': new_url,
                'enabled': bool(new_enabled),
                'note': new_note,
                'created_at': row['created_at'],
            }

    def delete_machine(self, machine_id: int) -> dict:
        with self._connect() as conn:
            row = conn.execute('SELECT id, name, url, enabled, note, created_at FROM machines WHERE id = ?',
                               (machine_id,)).fetchone()
            if row is None:
                raise StoreError('指定されたマシンが見つかりません')
            conn.execute('DELETE FROM machines WHERE id = ?', (machine_id,))
        return {
            'id': row['id'],
            'name': row['name'],
            'url': row['url'],
            'enabled': bool(row['enabled']),
            'note': row['note'],
            'created_at': row['created_at'],
        }

    # ---- トークン管理 ----
    def create_token(self, owner: str, *, allowed_machines: list[str] | None = None,
                     read_only: bool = False, note: str = '') -> tuple[dict, str]:
        owner = owner.strip()
        if not owner or len(owner) > MAX_OWNER:
            raise StoreError(f'名前は 1〜{MAX_OWNER} 文字にしてください')
        note = _validate_note(note)
        allowed_json = _normalize_allowed_machines(allowed_machines)
        secret = secrets.token_hex(32)
        thash = _token_hash(secret)
        now = _now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                '''INSERT INTO tokens
                   (owner, token_hash, token_secret, allowed_machines, read_only, enabled, note, created_at)
                   VALUES (?, ?, ?, ?, ?, 1, ?, ?)''',
                (owner, thash, secret, allowed_json, int(bool(read_only)), note, now),
            )
            tid = cur.lastrowid
        record = {
            'id': tid,
            'owner': owner,
            'secret': secret,
            'allowed_machines': _parse_allowed_machines(allowed_json),
            'read_only': bool(read_only),
            'enabled': True,
            'note': note,
            'created_at': now,
            'last_used_at': None,
        }
        return record, secret

    def list_tokens(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                '''SELECT id, owner, token_secret, allowed_machines, read_only, enabled, note, created_at, last_used_at
                   FROM tokens ORDER BY id DESC'''
            ).fetchall()
        return [
            {
                'id': r['id'],
                'owner': r['owner'],
                'secret': r['token_secret'],
                'allowed_machines': _parse_allowed_machines(r['allowed_machines']),
                'read_only': bool(r['read_only']),
                'enabled': bool(r['enabled']),
                'note': r['note'],
                'created_at': r['created_at'],
                'last_used_at': r['last_used_at'],
            }
            for r in rows
        ]

    def update_token(self, token_id: int, *, enabled: bool | None = None,
                     allowed_machines: list[str] | None = None,
                     update_allowed: bool = False,
                     read_only: bool | None = None,
                     owner: str | None = None,
                     note: str | None = None) -> dict:
        with self._connect() as conn:
            r = conn.execute('SELECT * FROM tokens WHERE id = ?', (token_id,)).fetchone()
            if r is None:
                raise StoreError('指定されたトークンが見つかりません')
            new_enabled = int(enabled) if enabled is not None else r['enabled']
            new_ro = int(read_only) if read_only is not None else r['read_only']
            new_allowed = _normalize_allowed_machines(allowed_machines) if update_allowed else r['allowed_machines']
            if owner is not None:
                new_owner = owner.strip()
                if not new_owner or len(new_owner) > MAX_OWNER:
                    raise StoreError(f'名前は 1〜{MAX_OWNER} 文字にしてください')
            else:
                new_owner = r['owner']
            new_note = _validate_note(note) if note is not None else r['note']
            conn.execute(
                'UPDATE tokens SET enabled = ?, read_only = ?, allowed_machines = ?, owner = ?, note = ? WHERE id = ?',
                (new_enabled, new_ro, new_allowed, new_owner, new_note, token_id),
            )
        return {
            'id': r['id'],
            'owner': new_owner,
            'secret': r['token_secret'],
            'allowed_machines': _parse_allowed_machines(new_allowed),
            'read_only': bool(new_ro),
            'enabled': bool(new_enabled),
            'note': new_note,
            'created_at': r['created_at'],
            'last_used_at': r['last_used_at'],
        }

    def delete_token(self, token_id: int) -> dict:
        with self._connect() as conn:
            r = conn.execute('SELECT id, owner FROM tokens WHERE id = ?', (token_id,)).fetchone()
            if r is None:
                raise StoreError('指定されたトークンが見つかりません')
            conn.execute('DELETE FROM tokens WHERE id = ?', (token_id,))
        return {'id': r['id'], 'owner': r['owner']}

    def authenticate(self, secret: str) -> dict | None:
        thash = _token_hash(secret)
        with self._connect() as conn:
            r = conn.execute(
                'SELECT id, owner, allowed_machines, read_only, enabled FROM tokens WHERE token_hash = ?',
                (thash,),
            ).fetchone()
            if r is None:
                return None
            if r['enabled']:
                conn.execute('UPDATE tokens SET last_used_at = ? WHERE id = ?', (_now_iso(), r['id']))
        return {
            'id': r['id'],
            'owner': r['owner'],
            'allowed_machines': _parse_allowed_machines(r['allowed_machines']),
            'read_only': bool(r['read_only']),
            'enabled': bool(r['enabled']),
        }

    # ---- 監査ログ ----
    def log_audit(self, *, remote_ip: str, token_id: int | None, token_owner: str | None,
                  machine: str | None, tool: str, ok: bool, duration_ms: int = 0, summary: str = '') -> None:
        ts = _now_iso()
        cutoff = (datetime.now(timezone.utc) - timedelta(days=AUDIT_RETENTION_DAYS)).isoformat(timespec='seconds')
        with self._connect() as conn:
            conn.execute(
                '''INSERT INTO audit_logs
                   (ts, remote_ip, token_id, token_owner, machine, tool, ok, duration_ms, summary)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                (ts, remote_ip, token_id, token_owner, machine, tool, int(bool(ok)), duration_ms, summary[:500]),
            )
            conn.execute('DELETE FROM audit_logs WHERE ts < ?', (cutoff,))

    def list_audit_logs(self, *, limit: int = 100, machine: str | None = None,
                        token_owner: str | None = None, ok: bool | None = None) -> list[dict]:
        limit = max(1, min(500, limit))
        clauses = []
        params: list = []
        if machine:
            clauses.append('machine = ?')
            params.append(machine)
        if token_owner:
            clauses.append('token_owner = ?')
            params.append(token_owner)
        if ok is not None:
            clauses.append('ok = ?')
            params.append(int(bool(ok)))
        where = ('WHERE ' + ' AND '.join(clauses)) if clauses else ''
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(
                f'''SELECT id, ts, remote_ip, token_id, token_owner, machine, tool, ok, duration_ms, summary
                    FROM audit_logs {where} ORDER BY id DESC LIMIT ?''',
                params,
            ).fetchall()
        return [
            {
                'id': r['id'],
                'ts': r['ts'],
                'remote_ip': r['remote_ip'],
                'token_id': r['token_id'],
                'token_owner': r['token_owner'],
                'machine': r['machine'],
                'tool': r['tool'],
                'ok': bool(r['ok']),
                'duration_ms': r['duration_ms'],
                'summary': r['summary'],
            }
            for r in rows
        ]
