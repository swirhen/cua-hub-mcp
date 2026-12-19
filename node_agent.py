"""Windows ノード側ブリッジ: ローカルの cua-driver mcp (stdio) を HTTP API として公開する。

Tailscale 上のハブサーバーからのみ接続を受ける前提。全リクエストに Bearer トークン認証を要求する。

環境変数:
  CUA_NODE_HOST         待ち受けアドレス（既定: 0.0.0.0）
  CUA_NODE_PORT         待ち受けポート（既定: 8016）
  CUA_NODE_SECRET       Bearer 認証シークレット（必須、または CUA_NODE_SECRET_FILE）
  CUA_NODE_SECRET_FILE  シークレットを読み込むファイルパス
  CUA_DRIVER_BIN        cua-driver 実行ファイル（省略時は自動検出）
  CUA_DRIVER_ARGS       cua-driver に渡す引数（既定: mcp --grant existing-profile）
  CUA_AZRAEL_BIN        WindowUseMCP.exe パス（省略時は LOCALAPPDATA から自動検出）
  CUA_AZRAEL_DISABLE=1  Azrael Window Use 併用を無効化する
"""
from contextlib import asynccontextmanager
from pathlib import Path
import asyncio
import hmac
import json
import logging
import os
import shlex
import shutil
import socket
import subprocess
import sys
import time

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

LOG = logging.getLogger('cua-node')
STDIO_LIMIT = 32 * 1024 * 1024  # スクリーンショット base64 応答用 32 MiB


def resolve_driver_bin() -> str:
    env_bin = os.environ.get('CUA_DRIVER_BIN', '').strip()
    if env_bin:
        return env_bin
    found = shutil.which('cua-driver')
    if found:
        return found
    local_app = os.environ.get('LOCALAPPDATA', '')
    if local_app:
        candidate = Path(local_app) / 'Programs' / 'Cua' / 'cua-driver' / 'bin' / 'cua-driver.exe'
        if candidate.is_file():
            return str(candidate)
    return 'cua-driver'


def resolve_azrael_bin() -> str | None:
    if os.environ.get('CUA_AZRAEL_DISABLE', '').strip() == '1':
        return None
    env_bin = os.environ.get('CUA_AZRAEL_BIN', '').strip()
    if env_bin:
        return env_bin if Path(env_bin).is_file() else None
    local_app = os.environ.get('LOCALAPPDATA', '')
    if local_app:
        candidate = Path(local_app) / 'WindowUseMCP' / 'WindowUseMCP.exe'
        if candidate.is_file():
            return str(candidate)
    return None


AZRAEL_READONLY_TOOLS = {
    'context', 'list_windows', 'inspect', 'capture', 'capture_desktop', 'status', 'list_task_macros',
}
AZRAEL_HIDDEN_TOOLS = {'ui_operation'}
AZRAEL_REPLACED_CUA_TOOLS = {
    'list_windows', 'press_key', 'set_value', 'scroll',
    'click', 'double_click', 'right_click', 'drag', 'type_text', 'move_cursor',
    'get_cursor_position', 'get_desktop_state', 'get_accessibility_tree', 'zoom', 'page',
    'set_agent_cursor_enabled', 'set_agent_cursor_motion', 'get_agent_cursor_state',
    'set_agent_cursor_theme', 'set_agent_cursor_badge',
}


def load_secret() -> str:
    val = os.environ.get('CUA_NODE_SECRET', '').strip()
    if val:
        return val
    secret_file = os.environ.get('CUA_NODE_SECRET_FILE', '').strip()
    if secret_file:
        p = Path(secret_file)
        if p.is_file():
            return p.read_text(encoding='utf-8').strip()
    default_file = Path.home() / '.cua-hub-node' / 'secret.txt'
    if default_file.is_file():
        return default_file.read_text(encoding='utf-8').strip()
    return ''


class CuaDriverError(Exception):
    pass


def detect_default_driver_args(driver_bin: str) -> list[str]:
    """CUA_DRIVER_ARGS 未指定時、0.77+ で追加された --legacy-mcp に対応していれば自動付与する。"""
    env_raw = os.environ.get('CUA_DRIVER_ARGS', '').strip()
    if env_raw:
        return shlex.split(env_raw)
    base_args = ['mcp', '--grant', 'existing-profile']
    try:
        extra = {'creationflags': subprocess.CREATE_NO_WINDOW} if sys.platform == 'win32' else {}
        proc = subprocess.run(
            [driver_bin, 'mcp', '--help'],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            **extra,
        )
        help_text = (proc.stdout or '') + '\n' + (proc.stderr or '')
        if '--legacy-mcp' in help_text:
            return ['mcp', '--legacy-mcp', '--grant', 'existing-profile']
    except Exception:
        pass
    return base_args


class CuaDriverClient:
    """stdio MCP 子プロセス（cua-driver / az_window_use）を持続的に管理し、JSON-RPC を直列実行する。"""

    def __init__(
        self,
        driver_bin: str | None = None,
        driver_args: list[str] | None = None,
        *,
        label: str = 'cua-driver',
    ):
        self.label = label
        self.driver_bin = driver_bin or resolve_driver_bin()
        if driver_args is not None:
            self.driver_args = driver_args
        else:
            self.driver_args = detect_default_driver_args(self.driver_bin)
        self._proc: asyncio.subprocess.Process | None = None
        self._lock = asyncio.Lock()
        self._next_id = 1
        self._tools_cache: list[dict] | None = None
        self.driver_version: str | None = None
        self.started_at = time.time()

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    async def _start_locked(self) -> None:
        if self.running:
            return
        LOG.info('%s を起動します: %s %s', self.label, self.driver_bin, ' '.join(self.driver_args))
        extra_kwargs = {'creationflags': subprocess.CREATE_NO_WINDOW} if sys.platform == 'win32' else {}
        self._proc = await asyncio.create_subprocess_exec(
            self.driver_bin,
            *self.driver_args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=STDIO_LIMIT,
            **extra_kwargs,
        )
        # stderr をバックグラウンドで読み捨ててパイプ詰まりを防ぐ
        asyncio.create_task(self._drain_stderr(self._proc))
        init_res = await self._rpc_locked(
            'initialize',
            {
                'protocolVersion': '2024-11-05',
                'capabilities': {},
                'clientInfo': {'name': 'cua-hub-node', 'version': '1.0.0'},
            },
        )
        server_info = init_res.get('serverInfo') if isinstance(init_res, dict) else None
        if isinstance(server_info, dict):
            self.driver_version = server_info.get('version')
        await self._notify_locked('notifications/initialized', {})

    async def _drain_stderr(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stderr is not None
        try:
            while True:
                line = await proc.stderr.readline()
                if not line:
                    break
                text = line.decode('utf-8', errors='replace').rstrip()
                if text:
                    LOG.debug('%s stderr: %s', self.label, text)
        except Exception:
            pass

    async def _stop_locked(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.returncode is None:
                    self._proc.terminate()
                    try:
                        await asyncio.wait_for(self._proc.wait(), timeout=3.0)
                    except asyncio.TimeoutError:
                        self._proc.kill()
            except Exception:
                pass
            self._proc = None

    async def _notify_locked(self, method: str, params: dict | None = None) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        payload = {'jsonrpc': '2.0', 'method': method}
        if params is not None:
            payload['params'] = params
        data = (json.dumps(payload, ensure_ascii=False) + '\n').encode('utf-8')
        self._proc.stdin.write(data)
        await self._proc.stdin.drain()

    async def _rpc_locked(self, method: str, params: dict | None = None, timeout: float = 120.0) -> dict:
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        req_id = self._next_id
        self._next_id += 1
        payload = {'jsonrpc': '2.0', 'id': req_id, 'method': method, 'params': params or {}}
        data = (json.dumps(payload, ensure_ascii=False) + '\n').encode('utf-8')
        self._proc.stdin.write(data)
        await self._proc.stdin.drain()

        async def read_response() -> dict:
            assert self._proc is not None and self._proc.stdout is not None
            while True:
                raw = await self._proc.stdout.readline()
                if not raw:
                    raise CuaDriverError(f'{self.label} プロセスが予期せず終了しました')
                line = raw.decode('utf-8', errors='replace').strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    LOG.warning('JSON 以外の出力を無視: %s', line[:200])
                    continue
                if msg.get('id') == req_id:
                    if 'error' in msg:
                        err = msg['error']
                        raise CuaDriverError(err.get('message', str(err)) if isinstance(err, dict) else str(err))
                    return msg.get('result', {})

        return await asyncio.wait_for(read_response(), timeout=timeout)

    async def _call_with_retry(self, method: str, params: dict | None = None, timeout: float = 120.0) -> dict:
        async with self._lock:
            last_err: Exception | None = None
            for attempt in range(2):
                try:
                    await self._start_locked()
                    return await self._rpc_locked(method, params, timeout=timeout)
                except (CuaDriverError, BrokenPipeError, ConnectionResetError, asyncio.TimeoutError) as e:
                    last_err = e
                    LOG.warning('%s 呼び出し失敗 (attempt %d): %s', self.label, attempt + 1, e)
                    await self._stop_locked()
            raise CuaDriverError(str(last_err))

    async def list_tools(self, refresh: bool = False) -> list[dict]:
        if self._tools_cache is not None and not refresh:
            return self._tools_cache
        res = await self._call_with_retry('tools/list', {}, timeout=30.0)
        tools = res.get('tools', [])
        self._tools_cache = tools
        return tools

    async def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        return await self._call_with_retry('tools/call', {'name': name, 'arguments': arguments or {}}, timeout=120.0)

    async def close(self) -> None:
        async with self._lock:
            await self._stop_locked()


def build_node_app(
    secret: str,
    client: CuaDriverClient | None = None,
    azrael_client: CuaDriverClient | None = None,
    *,
    auto_azrael: bool | None = None,
) -> Starlette:
    if not secret:
        raise ValueError('CUA_NODE_SECRET が設定されていません')
    drv = client or CuaDriverClient()
    if auto_azrael is None:
        auto_azrael = client is None
    az: CuaDriverClient | None = azrael_client
    if az is None and auto_azrael:
        az_bin = resolve_azrael_bin()
        if az_bin:
            az = CuaDriverClient(az_bin, ['--mcp'], label='az_window_use')
    az_tool_names: set[str] = set()
    cua_tool_names: set[str] = set()

    async def get_merged_tools(refresh: bool = False, prefer: str = 'cua') -> list[dict]:
        cua_tools = await drv.list_tools(refresh=refresh)
        cua_tool_names.clear()
        cua_tool_names.update(t.get('name', '') for t in cua_tools if t.get('name'))
        if az is None:
            az_tool_names.clear()
            return cua_tools
        try:
            az_raw = await az.list_tools(refresh=refresh)
        except Exception as e:
            LOG.warning('az_window_use からのツール一覧取得に失敗（cua-driver のみで継続）: %s', e)
            az_tool_names.clear()
            return cua_tools
        annotated_az: list[dict] = []
        next_az_names: set[str] = set()
        for t in az_raw:
            tname = t.get('name', '')
            if not tname or tname in AZRAEL_HIDDEN_TOOLS:
                continue
            tool_copy = dict(t)
            ann = dict(tool_copy.get('annotations') or {})
            if 'readOnlyHint' not in ann:
                ann['readOnlyHint'] = tname in AZRAEL_READONLY_TOOLS
            tool_copy['annotations'] = ann
            annotated_az.append(tool_copy)
            next_az_names.add(tname)
        az_tool_names.clear()
        az_tool_names.update(next_az_names)
        if prefer == 'az':
            filtered_cua = [
                t for t in cua_tools
                if t.get('name') not in AZRAEL_REPLACED_CUA_TOOLS and t.get('name') not in az_tool_names
            ]
            return filtered_cua + annotated_az
        # 既定（cua-driver 優先）: 重複ツールは cua-driver を使い、Azrael 固有ツールのみ追加
        az_only = [t for t in annotated_az if t.get('name') not in cua_tool_names]
        return cua_tools + az_only

    def check_auth(request: Request) -> bool:
        auth = request.headers.get('authorization', '')
        if not auth.startswith('Bearer '):
            return False
        token = auth[7:].strip()
        return hmac.compare_digest(token.encode('utf-8'), secret.encode('utf-8'))

    def _azrael_stopped_file() -> Path | None:
        override = os.environ.get('CUA_AZRAEL_STOPPED_FILE')
        if override:
            return Path(override)
        appdata = os.environ.get('APPDATA')
        if not appdata:
            return None
        return Path(appdata) / 'Azrael Window Use MCP' / 'stopped.json'

    def _is_azrael_stopped() -> bool:
        p = _azrael_stopped_file()
        if p is None or not p.exists():
            return False
        try:
            data = json.loads(p.read_text(encoding='utf-8'))
            return data.get('schema') != 1 or data.get('stopped') is not False
        except Exception:
            return True

    async def health(request: Request) -> JSONResponse:
        if not check_auth(request):
            return JSONResponse({'error': 'unauthorized'}, status_code=401)
        return JSONResponse(
            {
                'ok': True,
                'hostname': socket.gethostname(),
                'driver_running': drv.running,
                'driver_version': drv.driver_version,
                'azrael_enabled': az is not None,
                'azrael_running': az.running if az else False,
                'azrael_version': az.driver_version if az else None,
                'azrael_stopped': _is_azrael_stopped() if az is not None else False,
                'uptime_sec': int(time.time() - drv.started_at),
            }
        )

    async def _azrael_set_stopped(request: Request, stopped: bool) -> JSONResponse:
        if not check_auth(request):
            return JSONResponse({'error': 'unauthorized'}, status_code=401)
        if az is None:
            return JSONResponse({'error': 'azrael is not enabled'}, status_code=400)
        p = _azrael_stopped_file()
        if p is not None:
            p.parent.mkdir(parents=True, exist_ok=True)
            val = 'true' if stopped else 'false'
            p.write_text(f'{{"schema":1,"stopped":{val}}}\n', encoding='utf-8')
        await az.close()
        if sys.platform == 'win32' and 'WindowUseMCP' in (getattr(az, 'driver_bin', None) or ''):
            import subprocess
            subprocess.run(
                [
                    'powershell', '-NoProfile', '-Command',
                    "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -like '*WindowUseMCP*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }",
                ],
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                check=False,
            )
            await asyncio.sleep(0.5)
        try:
            await get_merged_tools(refresh=True)
        except Exception as e:
            return JSONResponse({'error': f'azrael restart failed: {e}'}, status_code=502)
        return JSONResponse(
            {
                'ok': True,
                'azrael_stopped': _is_azrael_stopped(),
                'azrael_running': az.running,
            }
        )

    async def azrael_resume(request: Request) -> JSONResponse:
        return await _azrael_set_stopped(request, False)

    async def azrael_stop(request: Request) -> JSONResponse:
        return await _azrael_set_stopped(request, True)

    async def tools(request: Request) -> JSONResponse:
        if not check_auth(request):
            return JSONResponse({'error': 'unauthorized'}, status_code=401)
        refresh = request.query_params.get('refresh') == '1'
        prefer = 'az' if request.query_params.get('backend') == 'az' else 'cua'
        try:
            tool_list = await get_merged_tools(refresh=refresh, prefer=prefer)
            return JSONResponse({'tools': tool_list})
        except Exception as e:
            return JSONResponse({'error': str(e)}, status_code=502)

    async def call(request: Request) -> JSONResponse:
        if not check_auth(request):
            return JSONResponse({'error': 'unauthorized'}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            return JSONResponse({'error': 'invalid json'}, status_code=400)
        name = body.get('name')
        arguments = body.get('arguments') or {}
        backend = body.get('backend', 'default')
        if not isinstance(name, str) or not name or not isinstance(arguments, dict):
            return JSONResponse({'error': 'name and arguments required'}, status_code=400)
        if not cua_tool_names or (az is not None and not az_tool_names):
            try:
                await get_merged_tools()
            except Exception:
                pass
        if backend == 'az':
            target = az if (az is not None and name in az_tool_names) else drv
        else:
            target = az if (az is not None and name in az_tool_names and name not in cua_tool_names) else drv
        try:
            res = await target.call_tool(name, arguments)
            return JSONResponse(res)
        except Exception as e:
            return JSONResponse(
                {'isError': True, 'content': [{'type': 'text', 'text': f'node error: {e}'}]},
                status_code=200,
            )

    @asynccontextmanager
    async def lifespan(_app):
        try:
            # 起動時にウォームアップ（失敗しても起動は継続）
            await get_merged_tools()
        except Exception as e:
            LOG.warning('起動時のツールウォームアップに失敗: %s', e)
        try:
            yield
        finally:
            await drv.close()
            if az is not None:
                await az.close()

    return Starlette(
        routes=[
            Route('/health', health, methods=['GET']),
            Route('/tools', tools, methods=['GET']),
            Route('/call', call, methods=['POST']),
            Route('/azrael/resume', azrael_resume, methods=['POST']),
            Route('/azrael/stop', azrael_stop, methods=['POST']),
        ],
        lifespan=lifespan,
    )


if __name__ == '__main__':
    import sys
    if sys.stdout is None or sys.stderr is None:
        log_dir = Path.home() / '.cua-hub-node' / 'logs'
        log_dir.mkdir(parents=True, exist_ok=True)
        log_fp = open(log_dir / 'node.log', 'a', encoding='utf-8', buffering=1)
        if sys.stdout is None:
            sys.stdout = log_fp
        if sys.stderr is None:
            sys.stderr = log_fp
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s', stream=sys.stderr, force=True)
    host = os.environ.get('CUA_NODE_HOST', '0.0.0.0')
    port = int(os.environ.get('CUA_NODE_PORT', '8016'))
    secret = load_secret()
    if not secret:
        raise SystemExit('CUA_NODE_SECRET または CUA_NODE_SECRET_FILE を設定してください')
    app = build_node_app(secret)
    uvicorn.run(app, host=host, port=port, access_log=False, log_config=None)
