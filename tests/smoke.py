"""cua-hub-mcp 通しテスト（モック cua-driver × 2 台 ＋ 中央ハブ）。"""
from pathlib import Path
import json
import os
import sys
import tempfile
import threading
import time

import httpx
import uvicorn

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR))
os.environ['CUA_HUB_ADMIN_INSECURE_COOKIE'] = '1'

import admin_auth  # noqa: E402
from hub_server import build_hub_app  # noqa: E402
from node_agent import CuaDriverClient, build_node_app  # noqa: E402

MOCK_DRIVER_CODE = r'''
import json, sys
node_name = sys.argv[1]
TOOLS = [
    {
        "name": "list_apps",
        "description": "List apps",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "type_text",
        "description": "Type text",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "screenshot",
        "description": "Take screenshot",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-cua", "version": "0.99.0"}}
    elif method == "tools/list":
        res = {"tools": TOOLS}
    elif method == "tools/call":
        p = msg.get("params") or {}
        tname = p.get("name")
        args = p.get("arguments") or {}
        if "machine" in args:
            res = {"isError": True, "content": [{"type": "text", "text": "unexpected machine key"}]}
        elif tname == "list_apps":
            res = {"isError": False, "content": [{"type": "text", "text": f"apps on {node_name}"}]}
        elif tname == "type_text":
            res = {"isError": False, "content": [{"type": "text", "text": f"typed on {node_name}: {len(args.get('text', ''))} chars"}]}
        elif tname == "screenshot":
            res = {"isError": False, "content": [{"type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png"}]}
        else:
            res = {"isError": True, "content": [{"type": "text", "text": "unknown tool"}]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
'''


MOCK_AZRAEL_CODE = r'''
import json, sys
node_name = sys.argv[1]
TOOLS = [
    {
        "name": "list_windows",
        "description": "List windows",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "batch",
        "description": "Batch steps",
        "inputSchema": {
            "type": "object",
            "properties": {"steps": {"type": "array"}},
            "required": ["steps"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ui_operation",
        "description": "Internal UI operation",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-az", "version": "0.2.36"}}
    elif method == "tools/list":
        res = {"tools": TOOLS}
    elif method == "tools/call":
        p = msg.get("params") or {}
        tname = p.get("name")
        args = p.get("arguments") or {}
        if tname == "list_windows":
            res = {"isError": False, "content": [{"type": "text", "text": f"az windows on {node_name}"}]}
        elif tname == "batch":
            res = {"isError": False, "content": [{"type": "text", "text": f"az batch on {node_name}: {len(args.get('steps', []))} steps"}]}
        else:
            res = {"isError": True, "content": [{"type": "text", "text": "unknown az tool"}]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
'''


def start_server(app, port: int):
    config = uvicorn.Config(app, host='127.0.0.1', port=port, log_level='warning', access_log=False)
    server = uvicorn.Server(config)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(50):
        if server.started:
            return server
        time.sleep(0.05)
    raise RuntimeError(f'port {port} did not start')


def run_tests() -> None:
    os.environ['CUA_HUB_ADMIN_INSECURE_COOKIE'] = '1'
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)
        mock_script = tmp_path / 'mock_driver.py'
        mock_script.write_text(MOCK_DRIVER_CODE, encoding='utf-8')
        admin_file = tmp_path / 'admin_auth.json'
        admin_auth.ADMIN_FILE = admin_file
        admin_auth._cache.update(key=None, data=None)
        admin_auth.save('admin', 'strong-pass-123')

        node1_secret = 'sec-node-1'
        node2_secret = 'sec-node-2'
        drv1 = CuaDriverClient(sys.executable, [str(mock_script), 'win-main'])
        drv2 = CuaDriverClient(sys.executable, [str(mock_script), 'win-sub'])
        s1 = start_server(build_node_app(node1_secret, drv1), 18016)
        s2 = start_server(build_node_app(node2_secret, drv2), 18017)
        hub_srv = start_server(build_hub_app(tmp_path / 'hub.db'), 18015)

        try:
            base = 'http://127.0.0.1:18015'
            csrf = {'X-Requested-With': 'cua-hub-admin', 'Content-Type': 'application/json'}
            with httpx.Client(base_url=base, timeout=10.0) as c:
                # 1. 未ログイン時は 401
                assert c.get('/admin/api/machines').status_code == 401

                # 2. CSRF ヘッダーなしは 403
                assert c.post('/admin/api/login', json={'username': 'admin', 'password': 'strong-pass-123'}).status_code == 403

                # 3. ログイン成功
                r = c.post('/admin/api/login', headers=csrf, json={'username': 'admin', 'password': 'strong-pass-123'})
                assert r.status_code == 200 and r.json()['logged_in'] is True

                # 4. マシン 2 台登録
                r1 = c.post('/admin/api/machines', headers=csrf, json={'name': 'win-main', 'url': 'http://127.0.0.1:18016', 'secret': node1_secret, 'note': 'main'})
                assert r1.status_code == 201, f'{r1.status_code} {r1.text}'
                r2 = c.post('/admin/api/machines', headers=csrf, json={'name': 'win-sub', 'url': 'http://127.0.0.1:18017', 'secret': node2_secret, 'note': 'sub'})
                assert r2.status_code == 201
                m2_id = r2.json()['machine']['id']

                # 5. 死活確認
                r = c.get('/admin/api/machines?check=1')
                assert r.status_code == 200
                assert all(m['online'] for m in r.json()['machines'])

                # 6. トークン発行（フル権限・読み取り専用＋win-main限定）
                t_full = c.post('/admin/api/tokens', headers=csrf, json={'owner': 'claude'}).json()['secret']
                t_ro_res = c.post('/admin/api/tokens', headers=csrf, json={'owner': 'muse-ro', 'allowed_machines': ['win-main'], 'read_only': True})
                t_ro = t_ro_res.json()['secret']
                t_ro_id = t_ro_res.json()['token']['id']

                # 7. 未知トークンは 404
                assert c.post('/mcp/' + '0' * 64, json={'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'}).status_code == 404

                # 8. initialize & tools/list (フル権限)
                r = c.post(f'/mcp/{t_full}', json={'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {}})
                assert r.status_code == 200 and r.json()['result']['serverInfo']['name'] == 'cua-hub-mcp'

                r = c.post(f'/mcp/{t_full}', json={'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'})
                tools = r.json()['result']['tools']
                names = [t['name'] for t in tools]
                assert names == ['list_machines', 'list_apps', 'type_text', 'screenshot']
                for t in tools[1:]:
                    assert 'machine' in t['inputSchema']['properties']
                    assert 'machine' in t['inputSchema']['required']

                # 9. read_only トークンでは type_text が隠れる
                r = c.post(f'/mcp/{t_ro}', json={'jsonrpc': '2.0', 'id': 3, 'method': 'tools/list'})
                ro_names = [t['name'] for t in r.json()['result']['tools']]
                assert ro_names == ['list_machines', 'list_apps', 'screenshot']

                # 10. list_machines (t_ro は win-main のみ)
                r = c.post(f'/mcp/{t_ro}', json={'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call', 'params': {'name': 'list_machines', 'arguments': {}}})
                lm = json.loads(r.json()['result']['content'][0]['text'])
                assert [x['name'] for x in lm['machines']] == ['win-main']

                # 11. t_ro で win-sub 呼び出し → 拒否
                r = c.post(f'/mcp/{t_ro}', json={'jsonrpc': '2.0', 'id': 5, 'method': 'tools/call', 'params': {'name': 'list_apps', 'arguments': {'machine': 'win-sub'}}})
                assert r.json()['result']['isError'] is True

                # 12. t_ro で type_text 呼び出し → 拒否
                r = c.post(f'/mcp/{t_ro}', json={'jsonrpc': '2.0', 'id': 6, 'method': 'tools/call', 'params': {'name': 'type_text', 'arguments': {'machine': 'win-main', 'text': 'secret'}}})
                assert r.json()['result']['isError'] is True

                # 13. t_full で type_text 実行（machine キー除去・機密引数マスク確認）
                r = c.post(f'/mcp/{t_full}', json={'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call', 'params': {'name': 'type_text', 'arguments': {'machine': 'win-sub', 'text': 'super-secret-password'}}})
                res = r.json()['result']
                assert res['isError'] is False
                assert 'typed on win-sub: 21 chars' in res['content'][0]['text']

                # 14. screenshot（ImageContent 透過）
                r = c.post(f'/mcp/{t_full}', json={'jsonrpc': '2.0', 'id': 8, 'method': 'tools/call', 'params': {'name': 'screenshot', 'arguments': {'machine': 'win-main'}}})
                assert r.json()['result']['content'][0]['type'] == 'image'

                # 15. マシン無効化後は拒否
                c.post(f'/admin/api/machines/{m2_id}/update', headers=csrf, json={'enabled': False})
                r = c.post(f'/mcp/{t_full}', json={'jsonrpc': '2.0', 'id': 9, 'method': 'tools/call', 'params': {'name': 'list_apps', 'arguments': {'machine': 'win-sub'}}})
                assert r.json()['result']['isError'] is True

                # 16. トークン無効化後は 403
                c.post(f'/admin/api/tokens/{t_ro_id}/update', headers=csrf, json={'enabled': False})
                assert c.post(f'/mcp/{t_ro}', json={'jsonrpc': '2.0', 'id': 10, 'method': 'tools/list'}).status_code == 403

                # 17. マシン・トークンの編集機能
                m1_id = r1.json()['machine']['id']
                r_me = c.post(f'/admin/api/machines/{m1_id}/update', headers=csrf, json={'url': 'http://127.0.0.1:18016', 'secret': '', 'note': 'updated-main'})
                assert r_me.status_code == 200 and r_me.json()['machine']['note'] == 'updated-main'
                # secret 空欄で既存シークレットが維持され、引き続き疎通できること
                r_chk = c.post(f'/mcp/{t_full}', json={'jsonrpc': '2.0', 'id': 11, 'method': 'tools/call', 'params': {'name': 'list_apps', 'arguments': {'machine': 'win-main'}}})
                assert r_chk.json()['result']['isError'] is False

                r_te = c.post(f'/admin/api/tokens/{t_ro_id}/update', headers=csrf, json={'owner': 'muse-edited', 'note': 'edited-note', 'allowed_machines': None, 'read_only': False, 'enabled': True})
                assert r_te.status_code == 200 and r_te.json()['token']['owner'] == 'muse-edited' and r_te.json()['token']['read_only'] is False

                # 18. 監査ログ確認（平文の super-secret-password が含まれないこと）
                logs = c.get('/admin/api/audit').json()['logs']
                assert len(logs) >= 6
                joined = json.dumps(logs, ensure_ascii=False)
                assert 'super-secret-password' not in joined
                assert '<redacted:21 chars>' in joined

                # 19. ハイブリッド構成（cua-driver + az_window_use）のルーティングと再帰マスク確認
                mock_az = tmp_path / 'mock_azrael.py'
                mock_az.write_text(MOCK_AZRAEL_CODE, encoding='utf-8')
                drv_hyb = CuaDriverClient(sys.executable, [str(mock_script), 'win-hyb'])
                az_hyb = CuaDriverClient(sys.executable, [str(mock_az), 'win-hyb'], label='az_window_use')
                s_hyb = start_server(build_node_app('sec-hyb', drv_hyb, az_hyb), 18018)
                try:
                    c.post(f'/admin/api/machines/{m1_id}/update', headers=csrf, json={'enabled': False})
                    c.post('/admin/api/machines', headers=csrf, json={'name': 'win-hyb', 'url': 'http://127.0.0.1:18018', 'secret': 'sec-hyb', 'note': 'hyb'})
                    # ツール一覧はキャッシュを強制更新して確認
                    c.post('/admin/api/tools/refresh', headers=csrf, json={})
                    # 既定（cua-driver 優先）: 重複ツールは cua-driver、Azrael 固有ツールのみ追加
                    r_hyb_tools = c.post(f'/mcp/{t_full}', json={'jsonrpc': '2.0', 'id': 12, 'method': 'tools/list'})
                    hyb_names = [t['name'] for t in r_hyb_tools.json()['result']['tools']]
                    assert 'list_apps' in hyb_names and 'type_text' in hyb_names and 'batch' in hyb_names
                    assert 'ui_operation' not in hyb_names

                    # /mcp/<token>/az（Azrael 優先）: type_text は隠れ、list_windows・batch は Azrael
                    r_az_tools = c.post(f'/mcp/{t_full}/az', json={'jsonrpc': '2.0', 'id': 13, 'method': 'tools/list'})
                    az_names = [t['name'] for t in r_az_tools.json()['result']['tools']]
                    assert 'list_apps' in az_names and 'list_windows' in az_names and 'batch' in az_names
                    assert 'type_text' not in az_names and 'ui_operation' not in az_names

                    # read_only トークンで list_windows は許可、batch は拒否
                    c.post(f'/admin/api/tokens/{t_ro_id}/update', headers=csrf, json={'read_only': True})
                    r_hyb_ro = c.post(f'/mcp/{t_ro}/az', json={'jsonrpc': '2.0', 'id': 14, 'method': 'tools/list'})
                    hyb_ro_names = [t['name'] for t in r_hyb_ro.json()['result']['tools']]
                    assert 'list_windows' in hyb_ro_names and 'batch' not in hyb_ro_names

                    # 既定 URL でも Azrael 固有の batch が Azrael へルーティングされ、ネスト text がマスクされること
                    r_batch = c.post(f'/mcp/{t_full}', json={
                        'jsonrpc': '2.0', 'id': 15, 'method': 'tools/call',
                        'params': {'name': 'batch', 'arguments': {'machine': 'win-hyb', 'steps': [{'action': 'text', 'text': 'nested-secret-xyz'}]}},
                    })
                    assert r_batch.json()['result']['isError'] is False
                    assert 'az batch on win-hyb: 1 steps' in r_batch.json()['result']['content'][0]['text']

                    # 既定 URL で type_text は cua-driver へルーティングされること
                    r_cua_call = c.post(f'/mcp/{t_full}', json={
                        'jsonrpc': '2.0', 'id': 16, 'method': 'tools/call',
                        'params': {'name': 'type_text', 'arguments': {'machine': 'win-hyb', 'text': 'cua-only-secret'}},
                    })
                    assert r_cua_call.json()['result']['isError'] is False
                    assert 'typed on win-hyb: 15 chars' in r_cua_call.json()['result']['content'][0]['text']

                    # /mcp/<token>/cua は削除されて 404
                    assert c.post(f'/mcp/{t_full}/cua', json={'jsonrpc': '2.0', 'id': 17, 'method': 'tools/list'}).status_code == 404

                    logs2 = json.dumps(c.get('/admin/api/audit').json()['logs'], ensure_ascii=False)
                    assert 'nested-secret-xyz' not in logs2
                    assert '<redacted:17 chars>' in logs2

                    # 20. 管理画面からの Azrael 停止状態確認と再開
                    stopped_file = tmp_path / 'az_stopped.json'
                    stopped_file.write_text('{"schema":1,"stopped":true}\n', encoding='utf-8')
                    old_env = os.environ.get('CUA_AZRAEL_STOPPED_FILE')
                    os.environ['CUA_AZRAEL_STOPPED_FILE'] = str(stopped_file)
                    try:
                        m_check = c.get('/admin/api/machines?check=1').json()['machines']
                        hyb_m = next(x for x in m_check if x['name'] == 'win-hyb')
                        assert hyb_m['azrael_stopped'] is True
                        r_res = c.post(f"/admin/api/machines/{hyb_m['id']}/azrael/resume", headers=csrf, json={})
                        assert r_res.status_code == 200 and r_res.json()['azrael_stopped'] is False, f"{r_res.status_code}: {r_res.text}"
                        assert json.loads(stopped_file.read_text(encoding='utf-8'))['stopped'] is False
                        r_stop = c.post(f"/admin/api/machines/{hyb_m['id']}/azrael/stop", headers=csrf, json={})
                        assert r_stop.status_code == 200 and r_stop.json()['azrael_stopped'] is True
                        assert json.loads(stopped_file.read_text(encoding='utf-8'))['stopped'] is True
                    finally:
                        if old_env is None:
                            os.environ.pop('CUA_AZRAEL_STOPPED_FILE', None)
                        else:
                            os.environ['CUA_AZRAEL_STOPPED_FILE'] = old_env
                finally:
                    s_hyb.should_exit = True

            print('ALL SMOKE TESTS PASSED')
        finally:
            hub_srv.should_exit = True
            s1.should_exit = True
            s2.should_exit = True


if __name__ == '__main__':
    run_tests()
