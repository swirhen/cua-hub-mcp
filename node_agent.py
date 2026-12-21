"""Windows ノード側ブリッジ: ローカルの cua-driver mcp (stdio) を HTTP API として公開する。

Tailscale 上のハブサーバーからのみ接続を受ける前提。全リクエストに Bearer トークン認証を要求する。

環境変数:
  CUA_NODE_HOST         待ち受けアドレス（既定: 0.0.0.0）
  CUA_NODE_PORT         待ち受けポート（既定: 8016）
  CUA_NODE_SECRET       Bearer 認証シークレット（必須、または CUA_NODE_SECRET_FILE）
  CUA_NODE_SECRET_FILE  シークレットを読み込むファイルパス
  CUA_DRIVER_BIN        cua-driver 実行ファイル（省略時は自動検出）
  CUA_DRIVER_ARGS       cua-driver に渡す引数（既定: mcp --grant existing-profile）
"""
from contextlib import asynccontextmanager
from pathlib import Path
import asyncio
import atexit
import faulthandler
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


class CuaDriverClient:
    """cua-driver mcp 子プロセスを持続的に管理し、JSON-RPC を直列実行する。"""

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
            raw_args = os.environ.get('CUA_DRIVER_ARGS', 'mcp --grant existing-profile').strip()
            self.driver_args = shlex.split(raw_args) if raw_args else ['mcp', '--grant', 'existing-profile']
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
        extra_kwargs = (
            {'creationflags': subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
            if sys.platform == 'win32'
            else {}
        )
        self._proc = await asyncio.create_subprocess_exec(
            self.driver_bin,
            *self.driver_args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=STDIO_LIMIT,
            **extra_kwargs,
        )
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


def build_node_app(secret: str, client: CuaDriverClient | None = None) -> Starlette:
    if not secret:
        raise ValueError('CUA_NODE_SECRET が設定されていません')
    drv = client or CuaDriverClient()

    def check_auth(request: Request) -> bool:
        auth = request.headers.get('authorization', '')
        if not auth.startswith('Bearer '):
            return False
        token = auth[7:].strip()
        return hmac.compare_digest(token.encode('utf-8'), secret.encode('utf-8'))

    async def health(request: Request) -> JSONResponse:
        if not check_auth(request):
            return JSONResponse({'error': 'unauthorized'}, status_code=401)
        return JSONResponse(
            {
                'ok': True,
                'hostname': socket.gethostname(),
                'driver_running': drv.running,
                'driver_version': drv.driver_version,
                'uptime_sec': int(time.time() - drv.started_at),
            }
        )

    async def tools(request: Request) -> JSONResponse:
        if not check_auth(request):
            return JSONResponse({'error': 'unauthorized'}, status_code=401)
        refresh = request.query_params.get('refresh') == '1'
        try:
            tool_list = await drv.list_tools(refresh=refresh)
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
        if not isinstance(name, str) or not name or not isinstance(arguments, dict):
            return JSONResponse({'error': 'name and arguments required'}, status_code=400)
        try:
            res = await drv.call_tool(name, arguments)
            return JSONResponse(res)
        except Exception as e:
            return JSONResponse(
                {'isError': True, 'content': [{'type': 'text', 'text': f'node error: {e}'}]},
                status_code=200,
            )

    @asynccontextmanager
    async def lifespan(_app):
        try:
            await drv.list_tools()
        except Exception as e:
            LOG.warning('起動時のツールウォームアップに失敗: %s', e)
        try:
            yield
        finally:
            await drv.close()

    return Starlette(
        routes=[
            Route('/health', health, methods=['GET']),
            Route('/tools', tools, methods=['GET']),
            Route('/call', call, methods=['POST']),
        ],
        lifespan=lifespan,
    )


if __name__ == '__main__':
    if sys.stdout is None or sys.stderr is None:
        log_dir = Path.home() / '.cua-hub-node' / 'logs'
        log_dir.mkdir(parents=True, exist_ok=True)
        log_fp = open(log_dir / 'node.log', 'a', encoding='utf-8', buffering=1)
        if sys.stdout is None:
            sys.stdout = log_fp
        if sys.stderr is None:
            sys.stderr = log_fp
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s', stream=sys.stderr, force=True)
    faulthandler.enable(file=sys.stderr, all_threads=True)

    def _log_unhandled(exc_type, exc_value, exc_tb):
        LOG.critical('未捕捉の例外で終了します', exc_info=(exc_type, exc_value, exc_tb))

    sys.excepthook = _log_unhandled
    atexit.register(lambda: LOG.info('cua-hub-node プロセスを終了します'))
    host = os.environ.get('CUA_NODE_HOST', '0.0.0.0')
    port = int(os.environ.get('CUA_NODE_PORT', '8016'))
    secret = load_secret()
    if not secret:
        raise SystemExit('CUA_NODE_SECRET または CUA_NODE_SECRET_FILE を設定してください')
    app = build_node_app(secret)
    uvicorn.run(app, host=host, port=port, access_log=False, log_config=None)
