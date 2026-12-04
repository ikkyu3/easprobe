# EAS Inspector

[English README](README.md)

**EAS Inspector** は、**許可を得た** Exchange ActiveSync (EAS) エンドポイントのセキュリティ診断、接続確認、プロトコル解析を行うコマンドラインツールです。ActiveSync 通信用のオフライン WBXML エンコーダー/デコーダーも備えています。

慎重かつ正直な EAS クライアントとして動作します。

- サーバーの応答は HTTP ステータスと EAS `Status` を**分けて**表示します。
- 満たせない端末ポリシーへの準拠を申告しません。
- 破壊的な操作は拒否します。

> **ステータス: アルファ版 (0.1.0)。** すべての機能はユニットテストとローカルの**モック** EAS サーバーで試験済みです。**実際の Microsoft Exchange サーバーでの動作確認はまだ一切行っていません。** [検証状況](#検証状況)を参照してください。

> **明示的に診断の許可を得たシステムに対してのみ使用してください。** POST コマンドを送るたびに、そのアカウントの端末パートナーシップ (DeviceId) がサーバーに登録されます。これはメールボックスの所有者と管理者から見えます。

---

## 主な機能

| 分野 | 内容 |
|---|---|
| 接続確認 (`connect`) | 以下を表示します (認証情報は送りません)。<ul><li>TLS バージョンと暗号スイート</li><li>サーバー証明書 (Subject、Issuer、SAN、有効期限、SHA-256) と検証結果</li><li>**TLS クライアント証明書の要求の有無** (ハンドシェイク時か、HTTP リクエスト後か)</li><li>未認証 OPTIONS のステータスと提示される認証方式</li><li>リダイレクトと応答時間</li></ul> |
| OPTIONS (`options`) | `MS-ASProtocolVersions`、`MS-ASProtocolCommands`、`MS-Server-ActiveSync` を表示します。OPTIONS が成功しても認証やメールボックスへのアクセスが成功したとは**限らない**ことを明示します。 |
| 認証 | 次の方式に対応し、どれも TLS クライアント証明書 (PEM、CRT+KEY、PKCS#12) と併用できます。<ul><li>Basic</li><li>NTLM (チャネルバインディング/EPA は既定で有効)</li><li>利用者が用意した OAuth Bearer トークン</li><li>認証なし (証明書のみ)</li></ul> |
| プロビジョニング (`provision`) | [MS-ASPROV] の 2 段階プロビジョニングです。<ul><li>ポリシーを取得し、各設定を評価して、**満たせない要件**を一覧表示します。</li><li>応答 (任意で実行) は、未充足の要件がない場合のみ `Status 1`、それ以外は `Status 3` (未適用) を送ります。</li><li>`4` (サードパーティによる準拠) は決して送らず、リモートワイプも決して応答しません。</li></ul> |
| メールボックス (読み取り) | `folders` (FolderSync)、`sync` (Sync GetChanges、読み取りのみ)、`estimate` (GetItemEstimate)、`settings` (UserInformation/OOF の取得)、`fetch` (ItemOperations Fetch) |
| メールボックス (状態変更) | `send-mail` (1 通のみ、明示した宛先は最大 5 件、確認が必須)、`settings --set-device-info` (確認が必須) |
| 任意リクエスト (`request`) | 許可リストにあるコマンドに限り、XML/WBXML 本文を安全性チェックの上で送信します。 |
| WBXML | オフラインの `encode`/`decode` です。[MS-ASWBXML] の全コードページ、名前空間、OPAQUE データ、トークン単位の注釈付き 16 進ダンプ、厳格/寛容モード、深さとサイズの上限に対応します。 |
| 通信解析 (`inspect`) | 生の HTTP メッセージ、Burp の「Save items」XML、WBXML 単体を解析します。クエリ (平文/base64)、ヘッダー、本文、EAS Status を表示します。 |
| 状態管理 | 次の値を**エンドポイント + ユーザー + DeviceId** ごとに分け、所有者のみ読み書きできるファイルに保存します。パスワードと Cookie は保存しません。<ul><li>PolicyKey、FolderSync キー、コレクションごとの SyncKey</li><li>フォルダー一覧</li><li>DeviceId/DeviceType、プロトコルバージョン</li></ul> |
| 出力 | コンソール、`--json`、XML (`--show-xml`)、WBXML 16 進 (`--show-wbxml`)、証跡ディレクトリ (JSON + XML + WBXML。レベルは `minimal` / `redacted` (既定) / `full`) |

## インストール

必要環境は Python **3.11 以上** です。依存ライブラリは `requests`、`requests-ntlm` (`pyspnego` を含む)、`cryptography`、`defusedxml` です。

PyPI には**まだ公開していません**。チェックアウトしたソースからインストールしてください。

```bash
git clone https://github.com/OWNER/eas-inspector.git
```

```bash
cd eas-inspector
```

### pipx を使う方法 (推奨。Kali Linux を含む)

Kali や最近の Debian/Ubuntu では、システムの Python が PEP 668 の「externally managed」に指定されています。そのため `pipx` を使ってください。

```bash
sudo apt install -y pipx
```

```bash
pipx install .
```

```bash
eas-inspector --version
```

### 仮想環境を使う方法

```bash
python3 -m venv .venv
```

```bash
. .venv/bin/activate
```

```bash
pip install .
```

Windows では `.venv\Scripts\activate` を使います。純粋な Python 実装なので Windows/macOS でも動作する見込みですが、実際に試験したのは Linux のみです。ファイル権限の制御 (所有者のみ) は POSIX 環境でだけ有効です。

## クイックスタート

**テスト用アカウント**と、**自分で管理するテスト用 DeviceId** を使ってください。パスワードは自分だけが読めるファイルに置くか、対話入力で渡します。

```bash
install -m 600 /dev/null ~/.eas-pw && ${EDITOR:-vi} ~/.eas-pw
```

1. 接続と TLS を確認します (認証情報は送りません)。

   ```bash
   eas-inspector connect --url https://mail.lab.example/Microsoft-Server-ActiveSync
   ```

2. 対応バージョンとコマンドを確認します。

   ```bash
   eas-inspector options --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw
   ```

3. 認証と、メールボックスに到達できるかを確認します。

   ```bash
   eas-inspector auth --mailbox-check --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

4. ポリシーを取得して評価します (第 1 段階のみ)。

   ```bash
   eas-inspector provision --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

5. 正直な応答 (第 2 段階) を送り、フォルダーと受信トレイを読み取ります。

   ```bash
   eas-inspector provision --acknowledge --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

   ```bash
   eas-inspector folders --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

   ```bash
   eas-inspector sync --folder Inbox --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

ポリシーにこのツールが満たせない要件 (端末パスワード、ストレージ暗号化など) が含まれる場合、応答は `Status 3` で送ります。ポリシーを強制するサーバーは、その後のメールボックス操作を拒否します (多くは EAS Status 142/141/139)。この拒否自体が診断結果です。本ツールはそれを回避しません。

同じオプションの繰り返しを避けるには、秘密情報を含まない設定を TOML プロファイル ([examples/profile.toml](examples/profile.toml)) に書き、`--config` で指定します。`password` や `token` などのキーを含むプロファイルは拒否されます。

## コマンド一覧

| コマンド | 通信 | サーバー状態の変更 | 備考 |
|---|---|---|---|
| `connect` | あり | なし | 認証情報は送りません。 |
| `options` | あり | なし | `--anonymous` を付けると認証なしで送ります。 |
| `auth` | あり | `--mailbox-check` 指定時のみ (FolderSync で端末パートナーシップが作成されます) | |
| `provision` | あり | 端末を登録します。`--acknowledge` でプロビジョニングを完了します。 | 応答は正直な内容のみです。 |
| `folders` | あり | 端末パートナーシップと同期状態 | `--reset` で SyncKey 0 からやり直します。 |
| `sync` | あり | 同期状態のみ (読み取り専用の GetChanges) | `--window-size` は 100 以下、`--pages` は 20 以下です。 |
| `estimate` | あり | なし | 14.0 以降の形式です。 |
| `settings` | あり | `--set-device-info` (`--confirm` が必要) | `--oof` で不在時応答を取得します。 |
| `fetch` | あり | なし | ServerId を指定して 1 件取得します。 |
| `send-mail` | あり | **あり** (メールを送信) | `--confirm` か対話での「yes」が必要です。宛先は最大 5 件、14.0 以降のみです。 |
| `request` | あり | 内容による | 許可リストのコマンドのみです。削除とワイプは拒否します。 |
| `encode` / `decode` / `inspect` / `codepages` / `cert-info` | なし | なし | オフラインで動作します。 |
| `state list\|show\|reset` | なし | なし | ローカルの状態ファイルを操作します。 |

すべてのオプションは `eas-inspector COMMAND --help` で確認できます。終了コードは次のとおりです。

| コード | 意味 |
|---|---|
| 0 | 成功 |
| 2 | 使い方・設定・認証情報の誤り |
| 3 | ネットワーク/プロキシ/TLS/証明書のエラー |
| 4 | 認証失敗 (HTTP 401/403) |
| 5 | その他の HTTP エラー |
| 6 | EAS Status エラー/プロトコルエラー |
| 7 | WBXML/XML/状態ファイルのエラー |
| 8 | 安全ポリシーによる拒否 |
| 9 | リクエスト上限への到達 |

## 認証と秘密情報

- **パスワードはコマンドライン引数では受け取りません**。そのためシェル履歴に残りません。読み取る優先順位は次のとおりです。
  1. `--password-file` (1 行目を読みます。グループやその他のユーザーが読める場合は警告します)
  2. `--password-stdin`
  3. 環境変数 `EAS_INSPECTOR_PASSWORD`
  4. 対話入力 (エコーなし)
- NTLM (`--auth ntlm`) は既定でチャネルバインディングトークン (EPA) を送ります。TLS を傍受するプロキシを経由する場合は `--no-ntlm-cbt` で無効にしてください。ドメインは `--domain` か `DOMAIN\user` の形で指定します。
- `--auth bearer` は、利用者が自分で取得したトークンを送ります。**OAuth トークンの取得 (ハイブリッドモダン認証のフロー) は未実装です。**
- `--auth none` は `Authorization` ヘッダーを送りません。証明書のみで認証する場合に使います ([MS-ASHTTP] 2.2.1.1.2.2)。
- **Kerberos/Negotiate は未実装です。** サーバーが提示している場合、`connect` はそのことを表示します。
- 認証の試行は 1 リクエストにつき 1 回だけです。再試行ループや認証情報リストの機能はありません。

## クライアント証明書

- PEM (証明書と秘密鍵を 1 ファイルに): `--client-cert client.pem`
- 証明書 (PEM/DER) と鍵 (暗号化されていても可) を別々に: `--client-cert client.crt --client-key client.key`
- PKCS#12: `--client-cert client.p12`

パスワードは `--cert-password-file`、環境変数 `EAS_INSPECTOR_CERT_PASSWORD`、または対話入力で渡します。秘密鍵は、**使い捨てのランダムなパスフレーズで暗号化**した上で、所有者のみが読める一時ファイル経由で OpenSSL に渡し、直ちに削除します。

`cert-info` を使うと、証明書の内容をオフラインで確認できます。`connect` は、サーバーが証明書を要求したかどうかと、そのタイミング (ハンドシェイク時か、HTTP リクエスト後の再ネゴシエーションまたは TLS 1.3 のポストハンドシェイク認証か) を表示します。詳しくは [docs/client-certificates.md](docs/client-certificates.md) を参照してください。

## Burp Suite/プロキシ

```bash
eas-inspector options --proxy http://127.0.0.1:8080 --ca-bundle ~/burp-ca.pem --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw
```

- TLS 検証は**有効なまま**使います。Burp の CA 証明書を PEM 形式 (`openssl x509 -inform der -in cacert.der -out burp-ca.pem`) に変換し、`--ca-bundle` で指定してください。`--insecure` は原因調査専用で、指定すると警告を表示します。
- 環境変数のプロキシ設定 (`HTTPS_PROXY` など) は**無視します**。経路は常に `--proxy` で明示します。
- **クライアント証明書と傍受:** Burp が TLS を傍受すると、サーバーから見えるのは Burp の TLS セッションです。`--client-cert` で指定した証明書は Burp に提示されるだけです。証明書は Burp 側 (*Settings → Network → TLS → Client TLS certificates*) に対象ホストを指定して設定してください。
- **NTLM チャネルバインディング**は TLS セッションに結び付いています。傍受を経由すると一致しなくなり、EPA を強制するサーバーは認証を拒否します。Burp を経由する場合は `--no-ntlm-cbt` を使ってください。この違い自体も診断の記録対象になります。
- プロキシ経由の `connect` が表示する TLS 情報は、傍受時はプロキシとの間のものです。

詳しくは [docs/burp.md](docs/burp.md) を参照してください。Burp で保存した項目は `eas-inspector inspect items.xml` でオフライン解析できます。

## WBXML ツール (オフライン)

```bash
eas-inspector encode examples/foldersync.xml -o foldersync.wbxml --hex
```

```bash
eas-inspector decode foldersync.wbxml --annotate --status
```

```bash
echo "03 01 6a 00 00 07 56 4c 03 31 34 32 00 01 01" > resp.hex && eas-inspector decode --from-hex resp.hex --status
```

- 入力 XML では、EAS の名前空間を XML 名前空間として書きます (`xmlns="AirSync"` など)。`AirSync:` (末尾のコロン付き) と `Gal` も受け付けます。DTD、エンティティ、外部参照は拒否します (XXE 対策として `defusedxml` を使用)。
- `ComposeMail:Mime` は常に OPAQUE としてエンコードします。他の要素も `i:opaque="base64|text"` (`xmlns:i="urn:eas-inspector:wbxml"`) で OPAQUE に指定できます。デコーダーも同じ属性を付けるため、往復変換で情報は失われません。
- `--lenient` を付けると、未知のトークンでエラーにせず、プレースホルダー要素として出力します。

## 出力・マスキング・証跡

マスキングは**既定で有効**です。

- 次の値はマスクします。
  - `Authorization`、`Cookie`、`Set-Cookie` の値
  - NTLM/Negotiate のデータ
  - プロキシ URL に含まれる認証情報
- メール本文、MIME、添付ファイル、パスワード、不在時メッセージは `[REDACTED content, N chars]` に置き換えます。
- 氏名、アドレス、件名などの個人情報は、同じ実行内で対応関係を追える `[REDACTED:pii:…]` トークンに置き換えます。
- `--show-wbxml` は生のバイト列なので、マスクされません。

`--evidence-dir` を指定すると、証跡 (ディレクトリ 0700、ファイル 0600) を保存します。`--evidence-level full` を指定すると、生の認証ヘッダーやメールの内容も保存されます。Basic 認証は暗号化ではなく base64 なので、パスワードが復元可能な形で残ります。取り扱いには注意してください。

## 安全設計

- **対象は明示した 1 つだけです。** すべてのリクエストを `--url` と同じスキーム・ホスト・ポートに送ります。リダイレクト (3xx と、HTTP 451 の `X-MS-Location`) は**報告のみで、追従しません**。
- **既定で低負荷です。**
  - 1 回の実行あたり最大 20 リクエスト (`--max-requests`、上限 500)
  - リクエスト間隔 0.5 秒
  - 再試行なし (HTTP 503 のみ `--max-retries` で最大 3 回まで)
  - 接続タイムアウト 10 秒、読み取りタイムアウト 30 秒
  - 応答サイズの上限 32 MiB
- **状態を変更する操作には明示的な確認が必要です:** SendMail、Settings の Set、Sync の Add/Change、ItemOperations の Move。
- **常に拒否する操作:**
  - 削除 (Sync の Delete、EmptyFolderContents)
  - リモートワイプへの応答
  - 許可リストにないコマンド
- **実装しない機能:** 大量の認証試行、パスワードスプレー、複数ホストのスキャン、既知の脆弱性の悪用、認証回避
- **正直なプロビジョニング:** ポリシー準拠を偽って申告しません。
- **端末識別子:** 指定がなければランダムな `EASI…` DeviceId を生成して保存します。実際の利用者の端末の DeviceId は決して使わないでください。
- TLS 検証は既定で有効です。

## 対応バージョン

| EAS プロトコルバージョン | 実装 | 実機 Exchange での検証 |
|---|---|---|
| 14.0 | あり | **未検証** |
| 14.1 | あり | **未検証** |
| 16.0 | あり | **未検証** |
| 16.1 | あり | **未検証** |
| 2.5 / 12.x | なし (WBXML のデコードは可能) | 未検証 |

想定している対象は、HTTPS で公開されたオンプレミスの Exchange Server 2019 です。ロードバランサー、リバースプロキシ、WAF/IPS、TLS 終端装置の背後にある構成も含みます。**Exchange Server Subscription Edition (SE)** も同様に動作する見込みですが、試験していないため**対応は表明しません**。

## 検証状況

| 分野 | 検証方法 |
|---|---|
| WBXML コーデック | ユニットテスト ([MS-ASWBXML] §3 の例とのバイト単位の一致、往復変換、不正入力) |
| base64 クエリ | [MS-ASHTTP] の例を使ったユニットテスト |
| TLS、クライアント証明書、CONNECT プロキシ、タイムアウト、リクエスト上限、リダイレクト | ローカルの TLS サーバーと、生成したテスト用 PKI による結合テスト |
| Basic/NTLM 認証 | ローカルのモックによる結合テスト |
| Provision、FolderSync、Sync、GetItemEstimate、Settings、ItemOperations、SendMail | **本プロジェクト用に作成したモックサーバー**による結合テスト |
| **Microsoft Exchange (全バージョン)** | **未検証。** 自分のラボ向けに、任意実行の実機テスト (`pytest -m live`) を用意しています。 |

Ubuntu 24.04 上で Python 3.11/3.12/3.13 で試験しました。Kali、Windows、macOS は未試験です。

## 制限事項と既知の問題

詳しくは [docs/limitations.md](docs/limitations.md) を参照してください。概要は次のとおりです。

- 未実装の機能:
  - Kerberos/Negotiate と OAuth トークンの取得
  - EAS 2.5/12.x 形式のコマンド
  - Ping、Search、ResolveRecipients、添付ファイルの取得、SmartReply/Forward、MeetingResponse
  - Autodiscover、マルチパート応答、HTTP/2
- Cookie は 1 回の実行中だけメモリに保持します。
- クライアント証明書要求の検出は、CPython の非公開 API (`SSLContext._msg_callback`) に依存しています。
- TLS 1.2 の再ネゴシエーションによる証明書要求 (IIS の仮想ディレクトリ単位の設定) は、IIS 実機では未検証です。

## 仕様の参照

機能ごとの対応表は [docs/spec-references.md](docs/spec-references.md) にあります。

- [MS-ASHTTP] Exchange ActiveSync: HTTP Protocol
- [MS-ASWBXML] Exchange ActiveSync: WAP Binary XML (WBXML) Algorithm
- [MS-ASCMD] Exchange ActiveSync: Command Reference Protocol
- [MS-ASPROV] Exchange ActiveSync: Provisioning Protocol

## 開発

```bash
pip install -e ".[dev]"
```

```bash
pytest
```

テストに Exchange サーバーは不要です。使い捨ての PKI を生成し、ローカルのモック EAS サーバーを起動して試験します。[CONTRIBUTING.md](CONTRIBUTING.md) と [SECURITY.md](SECURITY.md) も参照してください。

## ライセンス

MIT License です ([LICENSE](LICENSE))。Microsoft と Exchange は Microsoft Corporation の商標です。本プロジェクトは Microsoft とは無関係であり、Microsoft の承認を受けたものではありません。
