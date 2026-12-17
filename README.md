# cua-hub-mcp

複数台の Windows マシン上の `cua-driver` を Tailscale 経由で統括し、Web / 各種 AI クライアント（Claude / Antigravity / Muse 等）から Streamable HTTP MCP で操作できるようにする中継ハブサーバーです。

## アーキテクチャ

```text
AI クライアント（Claude / Antigravity / Muse 等）
   │  Streamable HTTP (https://example.com/cua_hub/mcp/<64桁hexトークン>)
   ▼
リバースプロキシ（Apache / Nginx、HTTPS 終端）
   │
   ▼
中央ハブ（Linux サーバー / hub_server.py, 127.0.0.1:8015）
   │  認証・権限制御・監査ログ・machine 引数ルーティング
   ├──(Tailscale / Bearer 認証)──▶ Windows ノード A（node_agent.py, :8016）──▶ cua-driver mcp
   ├──(Tailscale / Bearer 認証)──▶ Windows ノード B（node_agent.py, :8016）──▶ cua-driver mcp
   └──(Tailscale / Bearer 認証)──▶ Windows ノード C（node_agent.py, :8016）──▶ cua-driver mcp
```

## 主な機能
- **`list_machines` ＋ `machine` 引数の自動注入**: ツール数を増やさず、1 つの MCP 接続から複数台の Windows マシンを横断操作できます。
- **AI ごとのトークン管理**: 64 桁 hex トークンを発行し、有効/無効の即時切替、操作許可マシンの限定、読み取り専用モード（`readOnlyHint` ツールのみ許可）を設定できます。
- **監査ログ**: いつ・どの AI（トークン）・どの接続元が・どのマシンに・どのツールを呼んだかを SQLite に記録します（`text` や `password` 等の機密引数は `<redacted:N chars>` にマスク）。
- **管理画面（`/admin/`）**: マシンの追加・編集・死活確認、トークンの発行・編集・URL コピー、監査ログの閲覧・絞り込みが可能（PBKDF2-SHA256 ログイン・CSRF 保護・OS のダークモード追従）。
- **ブラウザ操作対応**: ノード側の `cua-driver` は既定で `mcp --grant existing-profile` で起動します。
- **`Azrael Window Use MCP` 併用対応**: `%LOCALAPPDATA%\WindowUseMCP\WindowUseMCP.exe` が導入されたノードでは `cua-driver` と自動併用し、アプリ起動終了・クリップボード・ブラウザ等は `cua-driver`、ウィンドウ観察・UI 操作・仮想入力は `WindowUseMCP` へルーティングします。管理画面から「az停止」／「az再開」の切り替えも可能です。

---

## 構築手順

### 1. 中央ハブ（Linux サーバー）

Python 3.10 以上が必要です。

```bash
git clone https://github.com/<your-account>/cua-hub-mcp.git
cd cua-hub-mcp
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 動作テスト
.venv/bin/python tests/smoke.py

# 管理画面のログイン情報を設定（1行目: ユーザー名, 2行目: パスワード8文字以上）
printf 'admin\nyour_strong_password\n' | .venv/bin/python admin_auth.py --stdin
```

#### systemd サービス化
`cua-hub-mcp.service` の `User` / `Group` / `WorkingDirectory` / `ExecStart` を環境に合わせて編集し、有効化します。

```bash
sudo cp cua-hub-mcp.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cua-hub-mcp.service
sudo systemctl status cua-hub-mcp.service
```

#### リバースプロキシ設定例（HTTPS 必須）
管理画面のセッション Cookie は `Secure` 属性が付くため、HTTPS 終端のリバースプロキシ配下で公開してください。

**Apache (`000-default.conf` 等):**
```apache
ProxyPass        /cua_hub/mcp/ http://127.0.0.1:8015/mcp/ connectiontimeout=5 timeout=130
ProxyPassReverse /cua_hub/mcp/ http://127.0.0.1:8015/mcp/

RedirectMatch 301 ^/cua_hub/admin$ /cua_hub/admin/
ProxyPass        /cua_hub/admin/ http://127.0.0.1:8015/admin/
ProxyPassReverse /cua_hub/admin/ http://127.0.0.1:8015/admin/
```

**Nginx:**
```nginx
location /cua_hub/mcp/ {
    proxy_pass http://127.0.0.1:8015/mcp/;
    proxy_read_timeout 130s;
}
location /cua_hub/admin/ {
    proxy_pass http://127.0.0.1:8015/admin/;
}
```

---

### 2. Windows クライアント（操作対象の各 Windows マシン）

1. **Tailscale** をインストールし、中央ハブと同じ Tailnet に参加させます。
2. **`cua-driver`** をインストールします（PowerShell）:
   ```powershell
   irm https://cua.ai/driver/install.ps1 | iex
   ```
3. **`Azrael Window Use MCP`（日本語化フォーク版・任意）** を導入する場合は、`felrer/azrael-window-use` のフォークである `https://github.com/swirhen/azrael-window-use`（`ja` ブランチ）をビルド・配置します（UI・トレイ・メッセージ日本語化、手動終了時の停止抑止、ウィンドウ自動配置オン/オフ、異常終了時自動停止オン/オフ対応）。
   - `git clone -b ja https://github.com/swirhen/azrael-window-use.git` → `npm ci` → `npm run build:native` → `node scripts/package.cjs --prepare --node <node.exeパス>` → `cargo build --release --manifest-path src-tauri/Cargo.toml` → `node scripts/package.cjs --host ...` で生成した `WindowUseMCP.exe` と `resources/` 一式を `%LOCALAPPDATA%\WindowUseMCP\` へ配置します。
   - 設定画面（または UTF-8 BOM なしの `%APPDATA%\Azrael Window Use MCP\permissions.json`）で権限モードを「すべて許可（`full`）」に設定し、必要に応じて「ウィンドウを自動配置する」「異常終了時に自動停止する」を調整します。
4. リポジトリを配置し、Python venv を作成して依存パッケージを入れます:
   ```powershell
   git clone https://github.com/<your-account>/cua-hub-mcp.git
   cd cua-hub-mcp
   python -m venv $HOME\.venv\cua-hub-mcp
   & $HOME\.venv\cua-hub-mcp\Scripts\python.exe -m pip install -r requirements.txt
   ```
5. **管理者として開いた PowerShell** で常駐タスク登録とファイアウォール設定（Tailscale `100.64.0.0/10` からの 8016 番ポートのみ許可）を実行します:
   ```powershell
   powershell -ExecutionPolicy Bypass -File windows\install.ps1
   Start-ScheduledTask -TaskName cua-hub-node
   ```
   - 初回実行時に `%USERPROFILE%\.cua-hub-node\secret.txt` にノード認証用シークレットが自動生成されます。
6. 中央ハブの管理画面（`https://example.com/cua_hub/admin/`）を開き、**マシン管理**から以下を登録して「死活確認」で `online` になることを確認します:
   - **マシン名**: 任意の識別名（例: `win-main`）
   - **ノード URL**: `http://<WindowsマシンのTailscale IP>:8016`
   - **ノードシークレット**: `%USERPROFILE%\.cua-hub-node\secret.txt` の内容

---

### 3. AI クライアントからの接続

管理画面の **トークン管理** で AI ごとにトークンを発行し、表示されたコネクタ URL（`https://example.com/cua_hub/mcp/<トークン>`）を各クライアントに登録します。

- **Claude（カスタムコネクタ）**: コネクタ URL をそのまま登録
- **Antigravity**: `~/.gemini/config/mcp_config.json` に以下を追加:
  ```json
  {
    "mcpServers": {
      "cua-driver": {
        "url": "https://example.com/cua_hub/mcp/<トークン>"
      }
    }
  }
  ```

---

## 環境変数

### 中央ハブ（`hub_server.py`）
| 変数名 | 既定値 | 説明 |
| --- | --- | --- |
| `CUA_HUB_HOST` | `127.0.0.1` | 待ち受けアドレス |
| `CUA_HUB_PORT` | `8015` | 待ち受けポート |
| `CUA_HUB_DB` | `./data/hub.db` | SQLite DB パス |
| `CUA_HUB_ADMIN_FILE` | `./admin_auth.json` | 管理画面ログイン情報 JSON パス |
| `CUA_HUB_ADMIN_INSECURE_COOKIE` | 未設定 | `1` で HTTP テスト用に `Secure` 属性を外す |

### Windows ノード（`node_agent.py`）
| 変数名 | 既定値 | 説明 |
| --- | --- | --- |
| `CUA_NODE_HOST` | `0.0.0.0` | 待ち受けアドレス |
| `CUA_NODE_PORT` | `8016` | 待ち受けポート |
| `CUA_NODE_SECRET` | 必須 | Bearer 認証シークレット（未設定時は `CUA_NODE_SECRET_FILE` または `~/.cua-hub-node/secret.txt` を参照） |
| `CUA_DRIVER_BIN` | 自動検出 | `cua-driver.exe` のパス |
| `CUA_DRIVER_ARGS` | `mcp --grant existing-profile` | `cua-driver` に渡す引数 |
| `CUA_AZRAEL_BIN` | 自動検出（`%LOCALAPPDATA%\WindowUseMCP\WindowUseMCP.exe`） | `WindowUseMCP.exe` のパス |
| `CUA_AZRAEL_DISABLE` | 未設定 | `1` で Azrael Window Use 併用を無効化 |
| `CUA_AZRAEL_STOPPED_FILE` | 自動検出（`%APPDATA%\Azrael Window Use MCP\stopped.json`） | Azrael 停止状態ファイルのパス |

---

## Windows 運用上の Tips

- **ディスプレイ消灯時に UWP アプリ等が描画されない場合**:
  物理モニターがオフになると信号喪失で描画が止まる環境では、HDMI ダミープラグを挿すか、[Virtual Display Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver) を導入してマルチディスプレイ設定を「表示画面を複製」にすると、画面消灯中も仮想ディスプレイ側で描画が維持されます。
- **RDP 切断後にロック画面になる場合**:
  Windows の仕様上、ロック画面中は GUI 操作が遮断されます。RDP 切断時にロックせずコンソールセッションへ戻すには、管理者権限で以下を実行して切断します:
  ```bat
  for /f "skip=1 tokens=3" %%s in ('query user %USERNAME%') do tscon %%s /dest:console
  ```

## セキュリティ上の注意
- `cua-driver` は操作対象 PC の画面読み取りとマウス・キーボード操作を行えます。管理画面のパスワードは強固なものにし、外部公開時は必ず HTTPS リバースプロキシ経由で運用してください。
- Windows 側の 8016 番ポートはインターネットや LAN 全体に公開せず、必ず Tailscale（`100.64.0.0/10`）からのみ許可してください。

## テスト
```bash
python tests/smoke.py
```
