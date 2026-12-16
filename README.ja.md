# EASProbe

[English](README.md)

## 概要

EASProbe は、Microsoft Exchange ActiveSync (EAS) の通信を調査・トラブルシューティングするためのコマンドラインツールです。WBXML のエンコード/デコード、クライアント証明書認証、プロトコルの調査、メールボックス同期のテストに対応しています。Linux(Kali Linux を含む)、macOS、Windows で動作し、Windows では Windows 証明書ストアのクライアント証明書も使えます。Windows での確認は Windows Server 2025 上の自動テストのみで、Windows 10/11 のデスクトップ版ではまだ動作を確認していません。

診断の許可を得たサーバーに対するセキュリティ診断やトラブルシューティングでの利用を想定しています。POST リクエストを送るコマンドは、テストアカウントに ActiveSync のデバイスパートナーシップを作成します。このパートナーシップは管理者から確認できます。

バージョン 0.2.0 は**実験的なアルファ版**です。ローカルのモックサーバー(Linux、macOS、Windows での自動テストと、Kali Linux 上での Burp Suite 経由を含む手動確認)と、Microsoft の仕様書に掲載された例で試験しています。**実際の Exchange Server での動作確認はまだ行っていません。** 0.x の間は、コマンドラインのオプションや出力形式が変わる可能性があります。詳しくは[互換性と制限事項](#互換性と制限事項)を参照してください。

## 機能

- 接続の確認
  - TLS バージョンとサーバー証明書
  - クライアント証明書の要求の有無
  - サーバーが提示する認証方式
- OPTIONS、Provision、FolderSync、Sync(読み取り専用)、GetItemEstimate、Settings、ItemOperations Fetch、SendMail、Autodiscover(プロトコルバージョン 14.0、14.1、16.0、16.1)
- 認証方式は Basic、NTLM(チャネルバインディング対応)、自分で用意した Bearer トークン、クライアント証明書のみ。いずれも TLS クライアント証明書(PEM、CRT+KEY、PKCS#12)と併用できます。
- Windows では、証明書ストア(`CurrentUser\MY`)のクライアント証明書を拇印(Thumbprint)で指定できます。この場合は Windows 標準の Schannel 版 `curl.exe` で通信するため、エクスポート不可の秘密鍵もエクスポートせずに使えます。
- ポリシーを取得し、設定ごとに評価します。すべての設定を満たす場合だけ準拠(Status 1)を申告し、それ以外は Status 3 を返します。
- HTTP ステータスと EAS の `Status` を分けて表示します。失敗時は、確認できた事実と、考えられる原因(未検証)を分けて表示します。
- [MS-ASWBXML] の全コードページに対応したオフラインの WBXML エンコーダー/デコーダーと、生の HTTP メッセージや Burp の「Save items」ファイルの解析機能があります。
- 安全上の制限
  - 通信は HTTPS のみです。隔離された検証環境で必要な場合だけ、`--allow-http` で平文 HTTP を明示的に許可できます。
  - 通信先は 1 ホストのみで、リダイレクトには追従しません。
  - HTTP リクエスト数の上限(既定 20。NTLM のハンドシェイクを含む)、送信間隔、タイムアウトを設けています。
  - 状態を変更する操作には確認が必要です。
  - 削除とリモートワイプへの応答は拒否します。
- 応答を成功と判定するのは、ルート要素がコマンドと一致し、仕様上必須の Status がすべて存在して成功を示し、本文が切り詰められていない場合だけです。
- コンソールと `--json` の出力には、プロトコル解析に必要な値(ユーザー名、URL、DeviceId、PolicyKey、SyncKey)をそのまま表示します。パスワード、`Authorization` の認証情報、Cookie、NTLM/Negotiate のトークンは常にマスクします。メール本文は `--show-body` または `--unmask` を指定した場合だけ表示します。`--mask` を指定すると、ユーザー名、PolicyKey、個人情報もマスクします。
- 証跡ファイルは既定の `redacted` レベルでマスクし、所有者だけがアクセスできる権限で作成します。マスクせずに残る項目は [docs/limitations.md](docs/limitations.md#evidence-and-masking) を参照してください。

## インストール

Python 3.11 以上が必要です。[PyPI](https://pypi.org/project/easprobe/) で公開しているリリースを pipx でインストールします。

```bash
pipx install easprobe
```

```bash
easprobe --version
```

Kali Linux では、先に `sudo apt install pipx` で pipx をインストールしてください。Windows では PowerShell で次を実行します。

```powershell
py -m pip install --user pipx; py -m pipx ensurepath
```

新しい PowerShell ウィンドウを開いてから `pipx install easprobe` を実行します。`easprobe doctor` で、Python、依存パッケージ、Windows では証明書ストアの利用に必要な curl とストアへのアクセスを確認できます。

ソースからインストールする場合は、クローンしたリポジトリで `pipx install .` を実行します。仮想環境での利用、ファイルの保存先、アンインストール方法は [docs/installation.md](docs/installation.md)、Windows での利用は [docs/windows.md](docs/windows.md)(英語)を参照してください。

## クイックスタート

テストアカウントのパスワードは、自分だけが読めるファイルに保存します(`--password-file` を省略すると対話入力を求められます)。パスワードをコマンドライン引数として渡すことはできません。

```bash
install -m 600 /dev/null ~/.eas-pw && ${EDITOR:-vi} ~/.eas-pw
```

```bash
export EAS_URL=https://mail.lab.example/Microsoft-Server-ActiveSync
```

```bash
easprobe connect --url "$EAS_URL"
```

```bash
easprobe options --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw
```

```bash
easprobe auth --mailbox-check --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
```

```bash
easprobe provision --acknowledge --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
```

```bash
easprobe sync --folder Inbox --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
```

`sync --folder Inbox` はフォルダー一覧を使うため、先に同じオプションで `easprobe folders` を一度実行してください。

毎回指定するオプションは、TOML 形式のプロファイル([examples/profile.toml](examples/profile.toml))にまとめて `--config` で指定できます。診断全体の流れは [docs/quickstart-security-assessment.md](docs/quickstart-security-assessment.md) を参照してください。

## コマンド

| コマンド | 用途 | サーバー状態の変更 |
|---|---|---|
| `connect` | TLS、証明書、認証方式、認証なしの OPTIONS | なし |
| `options` | 対応しているプロトコルバージョンとコマンド | なし |
| `auth` | 認証なしと認証ありの OPTIONS の比較。`--mailbox-check` で FolderSync も実行 | `--mailbox-check` 指定時にパートナーシップ |
| `provision` | ポリシーの取得と評価。`--acknowledge` で応答を送信 | パートナーシップ、ポリシーキー |
| `folders` | FolderSync | 同期状態 |
| `sync` | 1 フォルダーの Sync GetChanges | 同期状態 |
| `estimate` | GetItemEstimate | なし |
| `settings` | Settings の UserInformation と Oof の取得。`--set-device-info` で DeviceInformation の Set を送信 | `--set-device-info` 指定時(確認後) |
| `fetch` | ItemOperations Fetch で 1 件取得 | なし |
| `send-mail` | SendMail(1 通、宛先は最大 5 件) | あり(確認後) |
| `request` | 許可されたコマンドに任意の XML/WBXML 本文を送信 | 本文による(送信前に検査) |
| `autodiscover` | 指定した URL に対する Autodiscover | なし |
| `encode`、`decode`、`inspect` | オフラインでの WBXML 変換と通信の解析 | なし |
| `codepages`、`cert-info`、`state` | コードページ表、証明書の情報、保存された状態 | なし |
| `cert-list` | Windows 証明書ストア `CurrentUser\MY` の証明書一覧(Windows) | なし |
| `doctor` | 実行環境の確認(Python、依存パッケージ、curl、Schannel、証明書ストア) | なし |

すべてのオプションは `easprobe COMMAND --help` で確認できます。

ネットワーク系コマンドの出力オプション(`inspect` では `--mask` と `--unmask`)は次のとおりです。

| オプション | 効果 |
|---|---|
| `--json` | テキストの代わりに機械可読な JSON を出力 |
| `-v` | HTTP ヘッダーを表示(`Authorization`、Cookie、NTLM/Negotiate のデータはマスク) |
| `--show-xml` | 要求と応答の XML を表示(メール本文、MIME、パスワードは長さだけを表示) |
| `--show-wbxml` | WBXML をそのまま 16 進ダンプで表示(マスクなし) |
| `--mask` | ユーザー名、PolicyKey、アドレス、件名などの個人情報も、証跡ファイルと同様にマスク |
| `--unmask` | XML 内のメール本文、MIME、パスワードも表示(認証情報と Cookie はマスクしたまま) |

終了コード:

| コード | 意味 |
|---|---|
| 0 | 成功 |
| 2 | 使い方の誤り |
| 3 | ネットワーク/TLS のエラー |
| 4 | HTTP 401/403 |
| 5 | その他の HTTP エラー、または ActiveSync 以外の応答 |
| 6 | EAS Status のエラー |
| 7 | WBXML/XML/状態ファイルのエラー |
| 8 | 安全チェックによる拒否 |
| 9 | リクエスト数の上限 |
| 10 | 端末ポリシーによる拒否 |

## クライアント証明書

```bash
easprobe cert-info --client-cert device.p12
```

```bash
easprobe connect --url "$EAS_URL" --client-cert device.p12
```

対応している形式は次のとおりです。

- 秘密鍵を含む PEM
- 証明書と `--client-key` の組み合わせ
- PKCS#12(`.p12`/`.pfx`。AES、3DES、RC2 による暗号化)

鍵や PKCS#12 ファイルのパスワードは、対話入力または `--cert-password-file` で渡します。秘密鍵は、使い捨てのパスフレーズで暗号化した上で、所有者のみがアクセスできる一時ファイル経由で OpenSSL に渡します。`connect` は、サーバーが証明書を要求したかどうかと、その時点(ハンドシェイク時か HTTP リクエスト後か)を表示します。詳しくは [docs/client-certificates.md](docs/client-certificates.md) を参照してください。

Windows では、証明書ストアの証明書を拇印で指定できます。

```powershell
easprobe cert-list
```

```powershell
easprobe connect --url $env:EAS_URL --cert-thumbprint 0123456789ABCDEF0123456789ABCDEF01234567
```

秘密鍵は Windows の外に出ず、TLS ハンドシェイクの署名は Schannel が行うため、エクスポート不可の鍵も使えます。ストアの証明書は Basic、Bearer、証明書のみの認証と組み合わせられます。NTLM には NTLM 対応でビルドされた curl が必要ですが、動作確認した Windows の `curl.exe` は NTLM に対応していません。詳しくは [docs/windows.md](docs/windows.md)(英語)を参照してください。

## WBXML のエンコードとデコード

```bash
easprobe decode response.wbxml --annotate --status
```

```bash
easprobe encode request.xml -o request.wbxml --protocol-version 16.1
```

```bash
easprobe inspect saved-items.xml --extract work --unmask
```

- 改行の CR、XML で表せない文字、OPAQUE データを保持するため、往復変換で情報は失われません。
- XML の入力は、DTD とエンティティを無効にして解析します。
- `--protocol-version` を指定すると、そのバージョンで [MS-ASWBXML] に定義されていないタグを警告します。

## Burp Suite との連携

```bash
easprobe folders --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --proxy http://127.0.0.1:8080 --ca-bundle burp-ca.pem
```

- TLS 検証は有効なままです。Burp の CA 証明書は `--ca-bundle` で指定します。環境変数のプロキシ設定は無視します。
- Burp が TLS を復号する場合、クライアント証明書は Burp 側に設定してください。また NTLM のチャネルバインディングはサーバーと一致しなくなるため、NTLM では `--no-ntlm-cbt` を使ってください。Windows 証明書ストアのエクスポート不可の鍵は、Burp が復号する通信では使えません。
- `inspect` は Burp の「Save items」で書き出したファイルを解析します。`--extract` を付けると、各本文を編集・再エンコード用のファイルとして書き出します。

Burp Suite Community Edition での動作は、モックサーバーに対してのみ手動で確認しています。Burp 経由の NTLM は未確認です。詳しくは [docs/burp.md](docs/burp.md) を参照してください。

## 互換性と制限事項

| 対象 | 実装 | 動作確認 |
|---|---|---|
| EAS 14.0、14.1、16.0、16.1 | あり | モックサーバーと仕様書の例のみ |
| Exchange Server 2019 | 想定対象 | **未確認**([docs/live-exchange-validation.md](docs/live-exchange-validation.md)) |
| Exchange Server Subscription Edition | 2019 と同様の動作を想定 | **未確認** |
| Burp Suite | プロキシに対応 | モックサーバーに対して手動で確認(Community Edition v2026.8:HTTPS の復号、Burp に登録した PKCS#12 クライアント証明書、保存データの `inspect`)。Burp 経由の NTLM は**未確認** |
| Ubuntu 24.04、Python 3.11〜3.14 | 対応 | 自動テスト |
| Kali Linux rolling、Python 3.14 | 対応 | 公式コンテナイメージで自動テスト(Python 3.14.10)。0.1.0 を pipx と Python 3.14.7 でモックサーバーに対して手動確認 |
| Windows、Python 3.11 と 3.13 | 対応 | GitHub Actions の Windows Server 2025 で自動テスト(PowerShell からの pip/pipx インストールを含む)。Windows 10/11 と手動での利用は**未確認** |
| Windows 証明書ストア(`CurrentUser\MY`) | Schannel 版 `curl.exe` 経由で対応 | CI でモックサーバーに対し、エクスポート不可の EC 鍵と RSA 鍵で確認。スマートカードと TPM の鍵は**未確認** |
| macOS、Python 3.13 | 対応 | GitHub Actions で自動テスト。手動での利用は未確認 |

未実装の機能:

- Kerberos/Negotiate、OAuth トークンの取得
- EAS 2.5/12.x 形式のリクエスト
- Ping、Search、添付ファイル、フォルダーの変更、マルチパート応答
- Autodiscover のリダイレクトへの追従

パスワード、暗号化、カメラなど端末に適用するポリシー設定は、EASProbe が強制できないため「満たしていない」と表示します。詳しくは [docs/limitations.md](docs/limitations.md) を参照してください。

## ドキュメント

- [docs/installation.md](docs/installation.md): インストール、Kali Linux、ファイルの保存先
- [docs/windows.md](docs/windows.md): Windows、証明書ストア、トラブルシューティング(英語)
- [docs/quickstart-security-assessment.md](docs/quickstart-security-assessment.md): 基本的な診断の流れ
- [docs/live-exchange-validation.md](docs/live-exchange-validation.md): Exchange 2019 での動作確認手順
- [docs/burp.md](docs/burp.md): Burp Suite
- [docs/client-certificates.md](docs/client-certificates.md): クライアント証明書
- [docs/limitations.md](docs/limitations.md): 制限事項と既知の問題
- [docs/spec-references.md](docs/spec-references.md): 機能ごとの仕様書の参照箇所
- [docs/testing.md](docs/testing.md): テストの実行方法
- [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md)、[CHANGELOG.md](CHANGELOG.md)

docs 以下のドキュメントは英語のみです。

## ライセンス

MIT License です([LICENSE](LICENSE))。Microsoft と Exchange は Microsoft Corporation の商標です。本プロジェクトは Microsoft とは関係ありません。
