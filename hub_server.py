"""中央ハブ MCP サーバー: 複数 Windows マシンの cua-driver を束ね、Web から Streamable HTTP で中継する。

- MCP エンドポイント: POST /mcp/<64桁hexトークン>
- 管理ページ: /admin/（マシン管理・トークン管理・監査ログ）

環境変数:
  CUA_HUB_HOST                    待ち受けアドレス（既定: 127.0.0.1）
  CUA_HUB_PORT                    待ち受けポート（既定: 8015）
  CUA_HUB_DB                      SQLite ファイルパス（既定: <repo>/data/hub.db）
  CUA_HUB_ADMIN_FILE              管理ログイン情報（既定: <repo>/admin_auth.json）
  CUA_HUB_ADMIN_INSECURE_COOKIE=1 HTTP テスト用に Cookie の Secure 属性を外す
"""
from contextlib import asynccontextmanager
from pathlib import Path
import asyncio
import copy
import functools
import json
import logging
import os
import re
import time

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

import admin_auth
from store import MAX_NOTE, MAX_OWNER, HubStore, StoreError

REPO_DIR = Path(__file__).resolve().parent
ADMIN_DIR = REPO_DIR / 'admin'
PORT = int(os.environ.get('CUA_HUB_PORT', '8015'))
HOST = os.environ.get('CUA_HUB_HOST', '127.0.0.1')
DB_PATH = Path(os.environ.get('CUA_HUB_DB', REPO_DIR / 'data' / 'hub.db'))
CONNECTOR_PATH = re.compile(r'^/mcp/([0-9a-f]{64})(?:/(cua))?/?$')
MAX_MCP_BODY = 32 * 1024 * 1024
MAX_ADMIN_BODY = 8 * 1024
TOOLS_CACHE_TTL = 300.0
SENSITIVE_ARG_KEYS = {'text', 'value', 'content', 'script', 'password', 'secret', 'token'}

LOG = logging.getLogger('cua-hub')

LIST_MACHINES_TOOL = {
    'name': 'list_machines',
    'description': (
        '利用可能な Windows マシン一覧とオンライン状態（/health）を返す。'
        'ほかの cua-driver ツールを呼ぶ前に、まずこのツールで machine 名を確認すること。'
    ),
    'inputSchema': {
        'type': 'object',
        'properties': {},
        'additionalProperties': False,
    },
    'annotations': {
        'readOnlyHint': True,
        'destructiveHint': False,
        'idempotentHint': True,
        'openWorldHint': False,
    },
}

HUB_INSTRUCTIONS = (
    '複数台の Windows マシン上の cua-driver と Azrael Window Use を統括するリモート MCP ハブ。'
    '最初に list_machines を呼んで利用可能な machine 名とオンライン状態を確認し、'
    '以降のすべてのツール呼び出しで machine 引数に対象マシン名を指定すること。'
    'ウィンドウ観察・UI 操作・仮想入力は Azrael 系（context, list_windows, inspect, capture, batch, set_value, invoke, switched_input 等）、'
    'アプリ起動終了・クリップボード・ブラウザ操作は cua-driver 系（launch_app, kill_app, list_apps, clipboard_*, browser_* 等）を使うこと。'
)


def remote_from(request: Request) -> str:
    xff = request.headers.get('x-forwarded-for', '')
    if xff:
        return xff.split(',')[-1].strip() or '-'
    return request.client.host if request.client else '-'


def _redact_obj(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in SENSITIVE_ARG_KEYS and isinstance(v, str):
                out[k] = f'<redacted:{len(v)} chars>'
            else:
                out[k] = _redact_obj(v)
        return out
    if isinstance(obj, list):
        return [_redact_obj(x) for x in obj]
    if isinstance(obj, str) and len(obj) > 80:
        return f'<str:{len(obj)} chars>'
    return obj


def sanitize_args_for_audit(arguments: dict) -> str:
    """監査ログ用に引数を要約する（ネストした入力テキスト等の機密値もマスク）。"""
    parts = []
    for k, v in arguments.items():
        if k == 'machine':
            continue
        if k.lower() in SENSITIVE_ARG_KEYS and isinstance(v, str):
            parts.append(f'{k}=<redacted:{len(v)} chars>')
        elif isinstance(v, str) and len(v) > 80:
            parts.append(f'{k}=<str:{len(v)} chars>')
        else:
            parts.append(f'{k}={json.dumps(_redact_obj(v), ensure_ascii=False)}')
    return ' '.join(parts)[:300]


def inject_machine_param(raw_tools: list[dict]) -> list[dict]:
    """ベースツール一覧に list_machines を先頭追加し、各ツールに必須引数 machine を注入する。"""
    result = [copy.deepcopy(LIST_MACHINES_TOOL)]
    for t in raw_tools:
        if t.get('name') == 'list_machines':
            continue
        tool = copy.deepcopy(t)
        schema = tool.setdefault('inputSchema', {'type': 'object', 'properties': {}})
        props = schema.setdefault('properties', {})
        props['machine'] = {
            'type': 'string',
            'description': '操作対象のマシン名（list_machines で確認）',
        }
        req = list(schema.get('required') or [])
        if 'machine' not in req:
            req.insert(0, 'machine')
        schema['required'] = req
        result.append(tool)
    return result


def is_readonly_tool(tool: dict) -> bool:
    ann = tool.get('annotations') or {}
    return bool(ann.get('readOnlyHint', False))


# ------------------------------------------------------------
# 管理画面セキュリティ設定
# ------------------------------------------------------------
AUTH_COOKIE = 'cua_hub_admin'
SECURE_COOKIE = os.environ.get('CUA_HUB_ADMIN_INSECURE_COOKIE', '') != '1'
CSRF_HEADER = 'x-requested-with'
CSRF_VALUE = 'cua-hub-admin'
LOGIN_WINDOW = 600
LOGIN_MAX_FAILURES = 10
LOGIN_MAX_FAILURES_ALL = 50

SECURITY_HEADERS = {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
}


class AdminError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def secure(response: Response) -> Response:
    response.headers.update(SECURITY_HEADERS)
    return response


def error_resp(status: int, message: str) -> Response:
    return secure(JSONResponse({'error': message}, status_code=status))


def build_hub_app(db_path: Path | None = None) -> Starlette:
    store = HubStore(db_path or DB_PATH)
    http_client = httpx.AsyncClient(timeout=httpx.Timeout(120.0, connect=5.0))
    tools_cache: dict[str, dict] = {
        'default': {'tools': [copy.deepcopy(LIST_MACHINES_TOOL)], 'raw': [], 'fetched_at': 0.0},
        'cua': {'tools': [copy.deepcopy(LIST_MACHINES_TOOL)], 'raw': [], 'fetched_at': 0.0},
    }
    tools_lock = asyncio.Lock()
    login_failures: dict[str, list[float]] = {}

    async def refresh_tools(force: bool = False, backend: str = 'default') -> list[dict]:
        slot = tools_cache.setdefault(backend, {'tools': [copy.deepcopy(LIST_MACHINES_TOOL)], 'raw': [], 'fetched_at': 0.0})
        now = time.time()
        if not force and slot['raw'] and (now - slot['fetched_at'] < TOOLS_CACHE_TTL):
            return slot['tools']
        async with tools_lock:
            now = time.time()
            if not force and slot['raw'] and (now - slot['fetched_at'] < TOOLS_CACHE_TTL):
                return slot['tools']
            machines = store.list_machines(only_enabled=True)
            query = '?backend=cua' if backend == 'cua' else ''
            for m in machines:
                full = store.get_machine_by_name(m['name'])
                if not full:
                    continue
                try:
                    r = await http_client.get(
                        f'{full["url"]}/tools{query}',
                        headers={'Authorization': f'Bearer {full["secret"]}'},
                        timeout=5.0,
                    )
                    if r.status_code == 200:
                        raw = r.json().get('tools', [])
                        if isinstance(raw, list) and raw:
                            slot['raw'] = raw
                            slot['tools'] = inject_machine_param(raw)
                            slot['fetched_at'] = time.time()
                            return slot['tools']
                except Exception as e:
                    LOG.warning('マシン %s からツール一覧取得失敗 (backend=%s): %s', m['name'], backend, e)
            return slot['tools']

    async def check_machine_health(m_name: str) -> dict:
        full = store.get_machine_by_name(m_name)
        if not full:
            return {'name': m_name, 'online': False, 'error': 'not found'}
        try:
            r = await http_client.get(
                f'{full["url"]}/health',
                headers={'Authorization': f'Bearer {full["secret"]}'},
                timeout=3.0,
            )
            if r.status_code == 200:
                data = r.json()
                return {
                    'name': full['name'],
                    'enabled': full['enabled'],
                    'note': full['note'],
                    'online': bool(data.get('ok')),
                    'hostname': data.get('hostname'),
                    'driver_running': data.get('driver_running'),
                    'driver_version': data.get('driver_version'),
                    'azrael_running': data.get('azrael_running'),
                    'azrael_version': data.get('azrael_version'),
                    'azrael_stopped': bool(data.get('azrael_stopped', False)),
                }
            return {
                'name': full['name'],
                'enabled': full['enabled'],
                'note': full['note'],
                'online': False,
                'error': f'HTTP {r.status_code}',
            }
        except Exception as e:
            return {
                'name': full['name'],
                'enabled': full['enabled'],
                'note': full['note'],
                'online': False,
                'error': type(e).__name__,
            }

    # ---- MCP ハンドラ ----
    async def handle_mcp(request: Request) -> Response:
        m = CONNECTOR_PATH.match(request.url.path)
        if not m:
            return PlainTextResponse('not found', status_code=404)
        backend = m.group(2) or 'default'
        token = await asyncio.to_thread(store.authenticate, m.group(1))
        if token is None:
            return PlainTextResponse('not found', status_code=404)
        if not token['enabled']:
            return PlainTextResponse('このトークンは無効化されています', status_code=403)

        body = await request.body()
        if len(body) > MAX_MCP_BODY:
            return PlainTextResponse('request too large', status_code=413)
        try:
            req = json.loads(body)
        except ValueError:
            return JSONResponse({'jsonrpc': '2.0', 'id': None, 'error': {'code': -32700, 'message': 'Parse error'}}, status_code=400)

        req_id = req.get('id')
        method = req.get('method')
        params = req.get('params') or {}
        remote_ip = remote_from(request)

        # Notification（id なし）は 202 Accepted
        if req_id is None:
            return Response(status_code=202)

        if method == 'initialize':
            return JSONResponse(
                {
                    'jsonrpc': '2.0',
                    'id': req_id,
                    'result': {
                        'protocolVersion': params.get('protocolVersion', '2024-11-05'),
                        'capabilities': {'tools': {}},
                        'serverInfo': {'name': 'cua-hub-mcp', 'version': '1.0.0'},
                        'instructions': HUB_INSTRUCTIONS,
                    },
                }
            )

        if method == 'ping':
            return JSONResponse({'jsonrpc': '2.0', 'id': req_id, 'result': {}})

        if method == 'tools/list':
            all_tools = await refresh_tools(backend=backend)
            if token['read_only']:
                visible = [t for t in all_tools if t.get('name') == 'list_machines' or is_readonly_tool(t)]
            else:
                visible = all_tools
            return JSONResponse({'jsonrpc': '2.0', 'id': req_id, 'result': {'tools': visible}})

        if method == 'tools/call':
            t0 = time.monotonic()
            tool_name = params.get('name')
            arguments = params.get('arguments') or {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return JSONResponse(
                    {'jsonrpc': '2.0', 'id': req_id, 'error': {'code': -32602, 'message': 'Invalid params'}},
                    status_code=400,
                )

            if tool_name == 'list_machines':
                all_m = await asyncio.to_thread(store.list_machines, True)
                allowed = token['allowed_machines']
                target_names = [
                    x['name'] for x in all_m if allowed is None or x['name'] in allowed
                ]
                statuses = await asyncio.gather(*(check_machine_health(n) for n in target_names))
                dur = int((time.monotonic() - t0) * 1000)
                await asyncio.to_thread(
                    store.log_audit,
                    remote_ip=remote_ip,
                    token_id=token['id'],
                    token_owner=token['owner'],
                    machine=None,
                    tool='list_machines',
                    ok=True,
                    duration_ms=dur,
                    summary=f'count={len(statuses)}',
                )
                return JSONResponse(
                    {
                        'jsonrpc': '2.0',
                        'id': req_id,
                        'result': {
                            'content': [{'type': 'text', 'text': json.dumps({'machines': statuses}, ensure_ascii=False)}],
                            'isError': False,
                        },
                    }
                )

            machine_name = arguments.get('machine')
            if not isinstance(machine_name, str) or not machine_name.strip():
                dur = int((time.monotonic() - t0) * 1000)
                await asyncio.to_thread(
                    store.log_audit,
                    remote_ip=remote_ip, token_id=token['id'], token_owner=token['owner'],
                    machine=None, tool=tool_name, ok=False, duration_ms=dur, summary='missing machine arg',
                )
                return JSONResponse(
                    {
                        'jsonrpc': '2.0',
                        'id': req_id,
                        'result': {
                            'content': [{'type': 'text', 'text': '引数 machine を指定してください（list_machines で確認）'}],
                            'isError': True,
                        },
                    }
                )
            machine_name = machine_name.strip()

            # 許可マシンチェック
            allowed = token['allowed_machines']
            if allowed is not None and machine_name not in allowed:
                dur = int((time.monotonic() - t0) * 1000)
                await asyncio.to_thread(
                    store.log_audit,
                    remote_ip=remote_ip, token_id=token['id'], token_owner=token['owner'],
                    machine=machine_name, tool=tool_name, ok=False, duration_ms=dur, summary='machine not allowed',
                )
                return JSONResponse(
                    {
                        'jsonrpc': '2.0',
                        'id': req_id,
                        'result': {
                            'content': [{'type': 'text', 'text': f'このトークンにはマシン "{machine_name}" の操作権限がありません'}],
                            'isError': True,
                        },
                    }
                )

            # マシン存在・有効チェック
            machine = await asyncio.to_thread(store.get_machine_by_name, machine_name)
            if machine is None or not machine['enabled']:
                dur = int((time.monotonic() - t0) * 1000)
                await asyncio.to_thread(
                    store.log_audit,
                    remote_ip=remote_ip, token_id=token['id'], token_owner=token['owner'],
                    machine=machine_name, tool=tool_name, ok=False, duration_ms=dur, summary='machine unavailable',
                )
                return JSONResponse(
                    {
                        'jsonrpc': '2.0',
                        'id': req_id,
                        'result': {
                            'content': [{'type': 'text', 'text': f'マシン "{machine_name}" は未登録または無効化されています'}],
                            'isError': True,
                        },
                    }
                )

            # read_only トークンチェック
            if token['read_only']:
                all_tools = await refresh_tools(backend=backend)
                matched = next((t for t in all_tools if t.get('name') == tool_name), None)
                if matched is None or not is_readonly_tool(matched):
                    dur = int((time.monotonic() - t0) * 1000)
                    await asyncio.to_thread(
                        store.log_audit,
                        remote_ip=remote_ip, token_id=token['id'], token_owner=token['owner'],
                        machine=machine_name, tool=tool_name, ok=False, duration_ms=dur, summary='read_only denied',
                    )
                    return JSONResponse(
                        {
                            'jsonrpc': '2.0',
                            'id': req_id,
                            'result': {
                                'content': [{'type': 'text', 'text': f'読み取り専用トークンのためツール "{tool_name}" は実行できません'}],
                                'isError': True,
                            },
                        }
                    )

            # machine 引数を除いてノードへ中継
            forwarded_args = {k: v for k, v in arguments.items() if k != 'machine'}
            arg_summary = sanitize_args_for_audit(arguments)
            if backend == 'cua':
                arg_summary = f'[cua] {arg_summary}'.strip()
            call_payload = {'name': tool_name, 'arguments': forwarded_args}
            if backend == 'cua':
                call_payload['backend'] = 'cua'
            try:
                r = await http_client.post(
                    f'{machine["url"]}/call',
                    headers={'Authorization': f'Bearer {machine["secret"]}'},
                    json=call_payload,
                )
                dur = int((time.monotonic() - t0) * 1000)
                if r.status_code != 200:
                    await asyncio.to_thread(
                        store.log_audit,
                        remote_ip=remote_ip, token_id=token['id'], token_owner=token['owner'],
                        machine=machine_name, tool=tool_name, ok=False, duration_ms=dur,
                        summary=f'node HTTP {r.status_code} {arg_summary}',
                    )
                    return JSONResponse(
                        {
                            'jsonrpc': '2.0',
                            'id': req_id,
                            'result': {
                                'content': [{'type': 'text', 'text': f'ノード "{machine_name}" がエラーを返しました (HTTP {r.status_code})'}],
                                'isError': True,
                            },
                        }
                    )
                res_payload = r.json()
                is_err = bool(res_payload.get('isError', False))
                await asyncio.to_thread(
                    store.log_audit,
                    remote_ip=remote_ip, token_id=token['id'], token_owner=token['owner'],
                    machine=machine_name, tool=tool_name, ok=not is_err, duration_ms=dur,
                    summary=arg_summary,
                )
                return JSONResponse({'jsonrpc': '2.0', 'id': req_id, 'result': res_payload})
            except Exception as e:
                dur = int((time.monotonic() - t0) * 1000)
                await asyncio.to_thread(
                    store.log_audit,
                    remote_ip=remote_ip, token_id=token['id'], token_owner=token['owner'],
                    machine=machine_name, tool=tool_name, ok=False, duration_ms=dur,
                    summary=f'{type(e).__name__} {arg_summary}',
                )
                return JSONResponse(
                    {
                        'jsonrpc': '2.0',
                        'id': req_id,
                        'result': {
                            'content': [{'type': 'text', 'text': f'マシン "{machine_name}" への接続に失敗しました: {type(e).__name__}'}],
                            'isError': True,
                        },
                    }
                )

        return JSONResponse(
            {'jsonrpc': '2.0', 'id': req_id, 'error': {'code': -32601, 'message': f'Method not found: {method}'}},
            status_code=404,
        )

    # ---- 管理画面 API ----
    def logged_in(request: Request) -> bool:
        return admin_auth.verify_session(request.cookies.get(AUTH_COOKIE))

    async def read_admin_json(request: Request) -> dict:
        if request.headers.get(CSRF_HEADER) != CSRF_VALUE:
            raise AdminError(403, '管理ページの画面から操作してください')
        if not request.headers.get('content-type', '').startswith('application/json'):
            raise AdminError(415, 'JSON で送ってください')
        body = await request.body()
        if len(body) > MAX_ADMIN_BODY:
            raise AdminError(413, '送られた内容が大きすぎます')
        try:
            data = json.loads(body or b'{}')
        except ValueError:
            raise AdminError(400, 'JSON として読めませんでした') from None
        if not isinstance(data, dict):
            raise AdminError(400, 'JSON のオブジェクトで送ってください')
        return data

    def admin_endpoint(need_login: bool = True):
        def deco(fn):
            @functools.wraps(fn)
            async def wrapper(request: Request) -> Response:
                try:
                    if need_login and not logged_in(request):
                        raise AdminError(401, 'ログインが切れました。ログインし直してください')
                    return secure(await fn(request))
                except AdminError as e:
                    return error_resp(e.status, str(e))
                except StoreError as e:
                    return error_resp(400, str(e))
                except Exception:
                    LOG.exception('管理ページで予期しないエラー')
                    return error_resp(500, 'サーバー内部のエラーで処理できませんでした')
            return wrapper
        return deco

    async def admin_page(request: Request) -> Response:
        if request.url.path == '/admin':
            return secure(RedirectResponse('admin/', status_code=308))
        return secure(FileResponse(ADMIN_DIR / 'index.html', media_type='text/html; charset=utf-8'))

    async def admin_asset(request: Request) -> Response:
        name = request.path_params['name']
        types = {'admin.js': 'text/javascript; charset=utf-8', 'admin.css': 'text/css; charset=utf-8'}
        if name not in types:
            return secure(PlainTextResponse('not found', status_code=404))
        return secure(FileResponse(ADMIN_DIR / name, media_type=types[name]))

    @admin_endpoint(need_login=False)
    async def api_session(request: Request) -> Response:
        return JSONResponse({'logged_in': logged_in(request), 'configured': admin_auth.load() is not None})

    @admin_endpoint(need_login=False)
    async def api_login(request: Request) -> Response:
        data = await read_admin_json(request)
        remote = remote_from(request)
        now = time.time()
        for key in list(login_failures):
            login_failures[key] = [t for t in login_failures[key] if now - t < LOGIN_WINDOW]
            if not login_failures[key]:
                del login_failures[key]
        if len(login_failures.get(remote, [])) >= LOGIN_MAX_FAILURES or \
                sum(len(v) for v in login_failures.values()) >= LOGIN_MAX_FAILURES_ALL:
            raise AdminError(429, 'ログインの失敗が続いたので、10 分ほどおいてやり直してください')
        username, password = data.get('username'), data.get('password')
        if not isinstance(username, str) or not isinstance(password, str) or len(username) > 200 or len(password) > 200:
            raise AdminError(400, 'ユーザー名とパスワードを入れてください')
        if not await asyncio.to_thread(admin_auth.verify_password, username, password):
            login_failures.setdefault(remote, []).append(now)
            raise AdminError(401, 'ユーザー名かパスワードが違います')
        login_failures.pop(remote, None)
        response = JSONResponse({'logged_in': True})
        response.set_cookie(
            AUTH_COOKIE, admin_auth.make_session(), max_age=admin_auth.SESSION_TTL,
            httponly=True, samesite='strict', secure=SECURE_COOKIE, path='/',
        )
        return response

    @admin_endpoint(need_login=False)
    async def api_logout(request: Request) -> Response:
        await read_admin_json(request)
        response = JSONResponse({'logged_in': False})
        response.delete_cookie(AUTH_COOKIE, path='/', httponly=True, samesite='strict', secure=SECURE_COOKIE)
        return response

    @admin_endpoint()
    async def api_machines(request: Request) -> Response:
        if request.method == 'GET':
            machines = await asyncio.to_thread(store.list_machines)
            if request.query_params.get('check') == '1':
                statuses = await asyncio.gather(*(check_machine_health(m['name']) for m in machines))
                by_name = {s['name']: s for s in statuses}
                for m in machines:
                    st = by_name.get(m['name'], {})
                    m['online'] = st.get('online', False)
                    m['driver_version'] = st.get('driver_version')
                    m['azrael_version'] = st.get('azrael_version')
                    m['azrael_running'] = st.get('azrael_running')
                    m['azrael_stopped'] = st.get('azrael_stopped', False)
            return JSONResponse({'machines': machines})
        data = await read_admin_json(request)
        name, url, secret = data.get('name', ''), data.get('url', ''), data.get('secret', '')
        note = data.get('note', '')
        if not all(isinstance(x, str) for x in (name, url, secret, note)):
            raise AdminError(400, '入力形式が正しくありません')
        rec = await asyncio.to_thread(store.add_machine, name, url, secret, note)
        asyncio.create_task(refresh_tools(force=True))
        return JSONResponse({'machine': rec}, status_code=201)

    @admin_endpoint()
    async def api_machine_update(request: Request) -> Response:
        data = await read_admin_json(request)
        mid = request.path_params['machine_id']
        enabled = data.get('enabled')
        url = data.get('url')
        secret = data.get('secret')
        note = data.get('note')
        if enabled is not None and not isinstance(enabled, bool):
            raise AdminError(400, 'enabled は真偽値で指定してください')
        if any(v is not None and not isinstance(v, str) for v in (url, secret, note)):
            raise AdminError(400, 'url, secret, note は文字列で指定してください')
        rec = await asyncio.to_thread(
            store.update_machine, mid, enabled=enabled, url=url,
            secret=(secret if secret else None), note=note,
        )
        return JSONResponse({'machine': rec})

    @admin_endpoint()
    async def api_machine_delete(request: Request) -> Response:
        await read_admin_json(request)
        mid = request.path_params['machine_id']
        rec = await asyncio.to_thread(store.delete_machine, mid)
        return JSONResponse({'machine': rec})

    async def _proxy_machine_azrael(request: Request, action: str) -> Response:
        await read_admin_json(request)
        mid = request.path_params['machine_id']
        machines = await asyncio.to_thread(store.list_machines)
        target = next((m for m in machines if m['id'] == mid), None)
        if not target:
            raise AdminError(404, 'マシンが見つかりません')
        full = await asyncio.to_thread(store.get_machine_by_name, target['name'])
        if not full:
            raise AdminError(404, 'マシンが見つかりません')
        try:
            r = await http_client.post(
                f'{full["url"]}/azrael/{action}',
                headers={'Authorization': f'Bearer {full["secret"]}'},
                timeout=15.0,
            )
            if r.status_code != 200:
                raise AdminError(502, f'ノードからエラー応答 (HTTP {r.status_code})')
            return JSONResponse(r.json())
        except AdminError:
            raise
        except Exception as e:
            raise AdminError(502, f'ノードへの要求に失敗しました: {e}')

    @admin_endpoint()
    async def api_machine_azrael_resume(request: Request) -> Response:
        return await _proxy_machine_azrael(request, 'resume')

    @admin_endpoint()
    async def api_machine_azrael_stop(request: Request) -> Response:
        return await _proxy_machine_azrael(request, 'stop')

    @admin_endpoint()
    async def api_tokens(request: Request) -> Response:
        if request.method == 'GET':
            tokens = await asyncio.to_thread(store.list_tokens)
            return JSONResponse({'tokens': tokens, 'limits': {'owner': MAX_OWNER, 'note': MAX_NOTE}})
        data = await read_admin_json(request)
        owner = data.get('owner', '')
        note = data.get('note', '')
        read_only = bool(data.get('read_only', False))
        allowed = data.get('allowed_machines')
        if not isinstance(owner, str) or not isinstance(note, str):
            raise AdminError(400, '名前とメモの形式が正しくありません')
        rec, secret = await asyncio.to_thread(
            store.create_token, owner, allowed_machines=allowed, read_only=read_only, note=note
        )
        return JSONResponse({'token': rec, 'secret': secret}, status_code=201)

    @admin_endpoint()
    async def api_token_update(request: Request) -> Response:
        data = await read_admin_json(request)
        tid = request.path_params['token_id']
        enabled = data.get('enabled')
        read_only = data.get('read_only')
        update_allowed = 'allowed_machines' in data
        allowed = data.get('allowed_machines')
        owner = data.get('owner')
        note = data.get('note')
        if any(v is not None and not isinstance(v, str) for v in (owner, note)):
            raise AdminError(400, 'owner, note は文字列で指定してください')
        rec = await asyncio.to_thread(
            store.update_token, tid, enabled=enabled, read_only=read_only,
            allowed_machines=allowed, update_allowed=update_allowed,
            owner=owner, note=note,
        )
        return JSONResponse({'token': rec})

    @admin_endpoint()
    async def api_token_delete(request: Request) -> Response:
        await read_admin_json(request)
        tid = request.path_params['token_id']
        rec = await asyncio.to_thread(store.delete_token, tid)
        return JSONResponse({'token': rec})

    @admin_endpoint()
    async def api_audit(request: Request) -> Response:
        limit = int(request.query_params.get('limit', '100'))
        machine = request.query_params.get('machine') or None
        owner = request.query_params.get('owner') or None
        ok_param = request.query_params.get('ok')
        ok_val = None if ok_param in (None, '') else (ok_param == '1')
        logs = await asyncio.to_thread(store.list_audit_logs, limit=limit, machine=machine, token_owner=owner, ok=ok_val)
        return JSONResponse({'logs': logs})

    @admin_endpoint()
    async def api_tools_refresh(request: Request) -> Response:
        await read_admin_json(request)
        tools = await refresh_tools(force=True, backend='default')
        await refresh_tools(force=True, backend='cua')
        return JSONResponse({'count': len(tools)})

    @asynccontextmanager
    async def lifespan(_app):
        yield
        await http_client.aclose()

    return Starlette(
        routes=[
            Route('/mcp/{token:str}', handle_mcp, methods=['POST']),
            Route('/mcp/{token:str}/', handle_mcp, methods=['POST']),
            Route('/mcp/{token:str}/cua', handle_mcp, methods=['POST']),
            Route('/mcp/{token:str}/cua/', handle_mcp, methods=['POST']),
            Route('/admin', admin_page, methods=['GET']),
            Route('/admin/', admin_page, methods=['GET']),
            Route('/admin/{name:str}', admin_asset, methods=['GET']),
            Route('/admin/api/session', api_session, methods=['GET']),
            Route('/admin/api/login', api_login, methods=['POST']),
            Route('/admin/api/logout', api_logout, methods=['POST']),
            Route('/admin/api/machines', api_machines, methods=['GET', 'POST']),
            Route('/admin/api/machines/{machine_id:int}/update', api_machine_update, methods=['POST']),
            Route('/admin/api/machines/{machine_id:int}/delete', api_machine_delete, methods=['POST']),
            Route('/admin/api/machines/{machine_id:int}/azrael/resume', api_machine_azrael_resume, methods=['POST']),
            Route('/admin/api/machines/{machine_id:int}/azrael/stop', api_machine_azrael_stop, methods=['POST']),
            Route('/admin/api/tokens', api_tokens, methods=['GET', 'POST']),
            Route('/admin/api/tokens/{token_id:int}/update', api_token_update, methods=['POST']),
            Route('/admin/api/tokens/{token_id:int}/delete', api_token_delete, methods=['POST']),
            Route('/admin/api/audit', api_audit, methods=['GET']),
            Route('/admin/api/tools/refresh', api_tools_refresh, methods=['POST']),
        ],
        lifespan=lifespan,
    )


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    if admin_auth.load() is None:
        LOG.warning('管理ページのログイン情報が未設定です (%s)。python admin_auth.py --stdin で設定してください',
                    admin_auth.ADMIN_FILE)
    uvicorn.run(build_hub_app(), host=HOST, port=PORT, access_log=False)
