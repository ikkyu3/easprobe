# EAS Inspector

[English](README.md)

EAS Inspector は、許可を得たセキュリティ診断で Exchange ActiveSync (EAS) のエンドポイントを検証・解析するためのコマンドラインクライアントです。ActiveSync のやり取りを 1 段階ずつ実行し、次の内容を確認できます。

- TLS の確認
- OPTIONS
- 認証
- プロビジョニング
- FolderSync と Sync
- Autodiscover

HTTP ステータスと EAS の Status は分けて表示し、失敗した場合はその原因も示します。Burp Suite などで取得した通信を解析するための、オフラインの WBXML エンコーダー/デコーダーも備えています。

**ステータス:** 0.1.0(未リリース)。ローカルのモックサーバーと Microsoft の仕様書に掲載された例で試験しています。**実際の Exchange Server ではまだ動作確認していません。** 詳しくは[検証状況](#検証状況)を参照してください。

診断の許可を得たシステムに対してのみ使用してください。POST コマンドを送ると、テストアカウントに ActiveSync のデバイスパートナーシップが作成されます。このパートナーシップは管理者から確認できます。

## インストール

Python 3.11 以上が必要です。PyPI では未公開のため、ソースを取得してインストールします。

```bash
git clone https://github.com/<owner>/eas-inspector.git
```

```bash
cd eas-inspector
```

```bash
pipx install .
```

Kali Linux では、先に `sudo apt install pipx` で pipx をインストールしてください。仮想環境でのインストール、ファイルの保存先、アンインストール方法は [docs/installation.md](docs/installation.md) を参照してください。

## 使い方

テストアカウントのパスワードは、自分だけが読めるファイルに保存します。パスワードをコマンドライン引数として渡すことはできません。ファイルを指定しない場合は、対話入力を求められます。

```bash
install -m 600 /dev/null ~/.eas-pw && ${EDITOR:-vi} ~/.eas-pw
```

```bash
export EAS_URL=https://mail.lab.example/Microsoft-Server-ActiveSync
```

以下は通常の実行順です。

1. TLS、証明書、認証方式を確認します(認証情報は送りません)。

   ```bash
   eas-inspector connect --url "$EAS_URL"
   ```

2. 対応しているプロトコルバージョンとコマンドを確認します。

   ```bash
   eas-inspector options --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw
   ```

3. 認証情報を確認し、FolderSync でメールボックスにアクセスできるかを確認します。

   ```bash
   eas-inspector auth --mailbox-check --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

4. 端末ポリシーを取得・評価し、応答を返します。

   ```bash
   eas-inspector provision --acknowledge --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

5. フォルダー一覧と受信トレイを読み取ります。

   ```bash
   eas-inspector folders --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

   ```bash
   eas-inspector sync --folder Inbox --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

毎回指定するオプションは、TOML 形式のプロファイル([examples/profile.toml](examples/profile.toml))にまとめて `--config` で指定できます。

診断全体の流れは [docs/quickstart-security-assessment.md](docs/quickstart-security-assessment.md) にまとめています。

## コマンド

| コマンド | 用途 | サーバー状態の変更 |
|---|---|---|
| `connect` | TLS バージョン、サーバー証明書、クライアント証明書の要求、認証方式、認証なしの OPTIONS | なし |
| `options` | `MS-ASProtocolVersions`、`MS-ASProtocolCommands` | なし |
| `auth` | 認証なしと認証ありの OPTIONS を比較。`--mailbox-check` で FolderSync も実行 | `--mailbox-check` 指定時にパートナーシップ |
| `provision` | ポリシーを取得し、満たせない設定を表示。`--acknowledge` で応答を送信 | パートナーシップ、ポリシーキー |
| `folders` | FolderSync | 同期状態 |
| `sync` | 1 フォルダーの Sync GetChanges(読み取り専用) | 同期状態 |
| `estimate` | GetItemEstimate | なし |
| `settings` | Settings の UserInformation と Oof の取得。`--set-device-info` で DeviceInformation の Set を送信 | `--set-device-info` 指定時(確認が必要) |
| `fetch` | ItemOperations Fetch で 1 件取得 | なし |
| `send-mail` | SendMail(1 通、宛先は最大 5 件) | **あり**(確認が必要) |
| `request` | 許可されたコマンドに任意の XML/WBXML 本文を送信 | 本文による(送信前に検査) |
| `autodiscover` | 指定した URL に対する Autodiscover。リダイレクトは報告のみで追従しない | なし |
| `encode`、`decode`、`inspect`、`codepages`、`cert-info` | オフラインの WBXML・通信解析・証明書ツール | なし |
| `state` | 保存されたプロトコル状態の一覧表示、表示、削除 | なし |

認証方式は次のとおりです。

- `--auth basic`
- `--auth ntlm`(チャネルバインディングを既定で送信。`--no-ntlm-cbt` で無効化)
- `--auth bearer`(自分で取得したトークンを使用)
- `--auth none`(証明書のみの認証)

どの方式も、`--client-cert` で指定した TLS クライアント証明書(PEM、CRT+KEY、PKCS#12)と組み合わせられます。

### 終了コード

| コード | 意味 |
|---|---|
| 0 | 成功 |
| 2 | 使い方または設定の誤り |
| 3 | ネットワーク、プロキシ、TLS、証明書のエラー |
| 4 | HTTP 401/403 |
| 5 | その他の HTTP エラー、または ActiveSync 以外の応答 |
| 6 | EAS Status のエラー |
| 7 | WBXML/XML/状態ファイルのエラー |
| 8 | 安全チェックによる拒否 |
| 9 | リクエスト数の上限に到達 |
| 10 | 端末ポリシーによる拒否(EAS Status 139〜145 または HTTP 449) |

## 出力と証跡

すべての応答について、HTTP ステータス、EAS の `Status` 要素、仕様書に基づくその意味を表示します。HTTP 200 を成功と判定するのは、本文が有効な ActiveSync の WBXML で、失敗を示す Status を含まない場合だけです。失敗時の出力は、次の 3 つに分けて表示します。

- 確認できた事実
- 考えられる原因(未検証であることを明記)
- 次の手順

マスキングは既定で有効です。

- `Authorization`、Cookie の値、NTLM のデータ、プロキシの認証情報は削除します。
- メール本文は文字数のみを表示します。
- アドレス、氏名、件名は、実行ごとのトークンに置き換えます。

`--evidence-dir DIR` を指定すると、やり取りごとに JSON、XML、WBXML を保存します。ディレクトリは 0700、ファイルは 0600 で作成します。`--evidence-level full` を指定すると、Basic 認証の認証情報を含む生データも保存されるため、機密情報として扱ってください。

## 安全上の制限

- リクエストは `--url` と同じスキーム・ホスト・ポートにだけ送ります。リダイレクト、HTTP 451、Autodiscover のリダイレクトは報告するだけで、追従しません。
- 既定値は次のとおりです。
  - 1 回の実行で最大 20 リクエスト
  - リクエスト間隔 0.5 秒
  - 再試行なし
  - 接続タイムアウト 10 秒、読み取りタイムアウト 30 秒
- アイテムの削除、フォルダーを空にする操作、リモートワイプへの応答、許可リストにないコマンドは拒否します。
- ポリシーへの応答は事実のみを申告します。すべての設定を満たす場合だけ Status 1、それ以外は Status 3 を送ります。サードパーティによる管理を申告することもありません。
- TLS 検証は既定で有効です。環境変数のプロキシ設定は無視します。

## 検証状況

| 対象 | 検証方法 |
|---|---|
| WBXML コーデック | [MS-ASWBXML] §3 の例とバイト単位で一致することを確認。コードページ表の全トークンを仕様書と照合。[MS-ASCMD]/[MS-ASPROV] の XML 例を往復変換 |
| リクエスト | [MS-ASCMD] §4/§6、[MS-ASPROV] §4/§6 のリクエスト例・スキーマと比較 |
| TLS、クライアント証明書、NTLM、プロキシ、各種制限 | ローカルの TLS サーバー、生成した PKI、CONNECT プロキシを使った結合テスト |
| コマンドの一連の流れ | 本プロジェクト用に作成したモック(`tests/mock_eas.py`)を使った結合テスト |
| 動作環境 | Ubuntu 24.04(Python 3.11〜3.13)、コンテナ上の Kali Linux rolling(Python 3.14) |
| Microsoft Exchange Server | **未検証**。手順は [docs/live-exchange-validation.md](docs/live-exchange-validation.md) を参照 |
| Burp Suite | **未検証**。復号しない CONNECT プロキシでのみ試験 |

想定している対象は、Exchange Server 2019 上のプロトコルバージョン 14.0、14.1、16.0、16.1 です。Exchange Server Subscription Edition も同様に動作する見込みですが、試験していません。

## ドキュメント

- [docs/installation.md](docs/installation.md): pipx、venv、Kali Linux、ファイルの保存先、アンインストール
- [docs/quickstart-security-assessment.md](docs/quickstart-security-assessment.md): 基本的な診断の流れ
- [docs/live-exchange-validation.md](docs/live-exchange-validation.md): Exchange 2019 での動作確認手順
- [docs/burp.md](docs/burp.md): Burp Suite との併用
- [docs/client-certificates.md](docs/client-certificates.md): 証明書の形式と要求の検出
- [docs/limitations.md](docs/limitations.md): 未対応の機能と既知の問題
- [docs/spec-references.md](docs/spec-references.md): 機能ごとの仕様書の参照箇所
- [docs/testing.md](docs/testing.md): テストの実行方法

各ドキュメントは英語のみです。

## 開発

```bash
pip install -e ".[dev]"
```

```bash
pytest
```

```bash
ruff check src tests && mypy
```

[CONTRIBUTING.md](CONTRIBUTING.md) を参照してください。セキュリティ上の問題は [SECURITY.md](SECURITY.md) の手順で報告してください。

## ライセンス

MIT License です([LICENSE](LICENSE))。Microsoft と Exchange は Microsoft Corporation の商標です。本プロジェクトは Microsoft とは関係ありません。
