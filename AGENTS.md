# cua-hub-mcp 運用ルール

- `hub_server.py` が中央ハブ（`127.0.0.1:8015`）、`node_agent.py` が各 Windows マシンのブリッジ（`0.0.0.0:8016`）。
- 変更後は `python tests/smoke.py` を実行して全テストが通ることを確認すること。
- `data/`、`admin_auth.json`、`ADMIN.txt`、`TOKEN.txt`、`node_secret.txt` は Git 管理外。コミット・ログ出力しないこと。
- 監査ログには `type_text` 等の入力文字列を平文で残さず、`sanitize_args_for_audit` でマスクすること。
