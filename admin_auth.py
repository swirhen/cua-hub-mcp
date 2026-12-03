"""管理ページのログイン情報（ユーザー名とパスワード）とセッションの署名鍵。

サーバーにはパスワードそのものを置かず、PBKDF2-SHA256 のハッシュだけをファイル
（環境変数 CUA_HUB_ADMIN_FILE、既定はリポジトリ直下の admin_auth.json。Git 管理外、0600）に保存する。

  python admin_auth.py --stdin   標準入力の 1 行目をユーザー名、2 行目をパスワードとして保存する
"""
from pathlib import Path
import hashlib
import hmac
import json
import os
import secrets
import time

ADMIN_FILE = Path(os.environ.get('CUA_HUB_ADMIN_FILE', Path(__file__).resolve().parent / 'admin_auth.json'))
ITERATIONS = 310_000
MIN_PASSWORD = 8
SESSION_TTL = 12 * 60 * 60

_cache = {'key': None, 'data': None}


def load() -> dict | None:
    """保存されたログイン情報を返す（未設定・壊れているときは None）"""
    try:
        st = ADMIN_FILE.stat()
    except FileNotFoundError:
        return None
    key = (st.st_mtime_ns, st.st_size, st.st_ino)
    if _cache['key'] != key:
        try:
            data = json.loads(ADMIN_FILE.read_text(encoding='utf-8'))
            if not all(isinstance(data.get(k), str) and data[k] for k in ('username', 'salt', 'hash', 'secret')):
                data = None
        except (OSError, ValueError):
            data = None
        _cache.update(key=key, data=data)
    return _cache['data']


def _hash(password: str, salt: bytes, iterations: int) -> str:
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations).hex()


def save(username: str, password: str) -> None:
    username = username.strip()
    if not username or len(username) > 64:
        raise ValueError('ユーザー名は 1〜64 文字にする')
    if len(password) < MIN_PASSWORD:
        raise ValueError(f'パスワードは {MIN_PASSWORD} 文字以上にする')
    salt = secrets.token_bytes(16)
    data = {
        'username': username,
        'salt': salt.hex(),
        'iterations': ITERATIONS,
        'hash': _hash(password, salt, ITERATIONS),
        'secret': secrets.token_hex(32),
    }
    temporary = ADMIN_FILE.with_name(ADMIN_FILE.name + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(data, f)
    os.replace(temporary, ADMIN_FILE)


def verify_password(username: str, password: str) -> bool:
    data = load()
    if data is None:
        return False
    expected = _hash(password, bytes.fromhex(data['salt']), int(data.get('iterations', ITERATIONS)))
    user_ok = hmac.compare_digest(username.encode('utf-8'), data['username'].encode('utf-8'))
    pass_ok = hmac.compare_digest(expected, data['hash'])
    return user_ok and pass_ok


def _sign(secret: str, issued_at: int) -> str:
    return hmac.new(bytes.fromhex(secret), f'session:{issued_at}'.encode(), hashlib.sha256).hexdigest()


def make_session() -> str:
    data = load()
    if data is None:
        raise RuntimeError('ログイン情報が未設定')
    issued_at = int(time.time())
    return f'{issued_at}.{_sign(data["secret"], issued_at)}'


def verify_session(value: str | None) -> bool:
    data = load()
    if data is None or not value or '.' not in value:
        return False
    issued, _, signature = value.partition('.')
    if not issued.isdigit():
        return False
    issued_at = int(issued)
    if not (0 <= time.time() - issued_at <= SESSION_TTL):
        return False
    return hmac.compare_digest(signature, _sign(data['secret'], issued_at))


if __name__ == '__main__':
    import sys
    if sys.argv[1:] != ['--stdin']:
        sys.exit(__doc__)
    lines = sys.stdin.read().lstrip('\ufeff').replace('\r', '').split('\n')
    if len(lines) < 2:
        sys.exit('1 行目にユーザー名、2 行目にパスワードを渡す')
    save(lines[0], lines[1])
    print(f'{ADMIN_FILE} にログイン情報を保存しました（ログイン中のブラウザはすべてログアウトされます）')
