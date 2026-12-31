# fwTPM 概要

wolfTPM の fwTPM (fTPM とも呼ばれます) は、wolfCrypt の暗号プリミティブを基盤とするファームウェア TPM 2.0 です。テスト専用のエミュレータではありません。スタンドアロンのサーバープロセス (`fwtpm_server`) として動作するか、組み込みファームウェアイメージにリンクして使用できる、ポータブルな TPM 2.0 コマンドプロセッサです。RSA、ECC、AES、およびすべての機能グループを有効にしたデフォルトビルドでは、TPM 2.0 Revision 1.38 の 112 個のコマンドコードのうち 107 個がディスパッチテーブルに含まれます。さらに Version 184 での追加 8 個を加えて 115 個となり、Version 185 のポスト量子コマンド 8 個を加えると 123 個になります。カウント方法と、最小限のセルフテストなどの既知の制限については、以下のコマンドカバレッジを参照してください。

fwTPM はテストに使用できるほか、ディスクリート TPM チップが利用できない、または使いたくない環境での本番運用、セキュリティ重視、分離型のデプロイメントにも使用できます。そのようなデプロイメントでは、TPM のセキュリティはそれをホストするプラットフォームに依存します。ファームウェア TPM は、それ自体ではディスクリート TPM チップのような物理的な分離を提供しません。そのため、インテグレーターが分離 (別コア、TrustZone のセキュアワールドなど) を用意し、NV ストレージを保護する必要があります。デフォルトのファイルベース NV ストアは、階層シード、認可値、秘密鍵を平文で保持し、`fwtpm_server` 自体は開発およびテスト用のツールです。また、fwTPM は TPM シリコンのないプラットフォームにポスト量子暗号と SPDM を提供します。

統合モデルの例:

- ディスクリート TPM チップのない**組み込みおよび IoT プラットフォーム** (SPI または I2C の TIS HAL によるベアメタル)
- 別コア上で動作する TPM、TrustZone のセキュアワールド、Linux アプリケーションプロセッサの隣にあるロックステップのリアルタイムコアなどの**分離型デプロイメント**。分離はプラットフォームによって実現され、fwTPM が提供するものではありません。
- TPM に依存するアプリケーションの**開発とテスト** (swtpm や Microsoft TPM シミュレータのドロップイン代替)
- TPM 機能を必要とする **CI/CD パイプライン** (tpm2-tools と互換性のあるソケットトランスポート)
- ハードウェアが利用可能になる前の TPM ワークフローの**プロトタイピング**
- TPM シリコンなしでの**ポスト量子および SPDM の作業** ([ポスト量子サポート](post-quantum.md)と [SPDM レスポンダ](spdm.md)を参照)

## 機能

- デフォルトビルドで Revision 1.38 の 112 個のコマンドコードのうち 107 個をカバーする TPM 2.0 コマンドプロセッサ。制限事項はコマンドカバレッジに記載しています。
- Microsoft TPM シミュレータプロトコルを使用する TCP ソケットトランスポート。wolfTPM のサンプルおよび tpm2-tools と互換性があります。mssim と swtpm の両方の TCTI プロトコルがコマンドポート上で自動検出されます。
- POSIX 共有メモリ上の TIS レジスタレベルトランスポート、またはベアメタル統合向けの SPI もしくは I2C 上の TIS レジスタレベルトランスポート。
- I/O と NV ストレージのための HAL 抽象化により、移植時にコアロジックを変更する必要がありません。[HAL と移植](hal-and-porting.md)を参照してください。
- `--enable-pqc` によるポスト量子暗号: TCG TPM 2.0 Library Specification Version 185 に基づく ML-DSA (FIPS 204) 署名と ML-KEM (FIPS 203) 鍵カプセル化。`--enable-pqc` と `--enable-v185` はプロジェクト全体では別個のモードですが、fwTPM のビルドでは configure が `--enable-pqc` を完全な Version 185 モードに引き上げるため、fwTPM に関しては両者の動作は同じです。`--enable-fwtpm` が両方を備えた wolfCrypt に対してビルドされる場合、configure は PQC を自動検出します。[ポスト量子サポート](post-quantum.md)を参照してください。
- シリコンなしで SPDM スタックをテストするための SPDM 1.3 レスポンダ。[SPDM レスポンダ](spdm.md)を参照してください。
- 制約のあるターゲット向けにビルドを縮小するコンパイル時機能ゲート (`FWTPM_NO_*`)。[ビルド](building.md)を参照してください。

## アーキテクチャ

```
+---------------------+     +-------------------------------+
| wolfTPM Client App  |     |  fwtpm_server (or embedded)   |
| (examples, tests)   |     |                               |
+----------+----------+     |  +-------------------------+  |
           |                |  | Transport Layer         |  |
     TCP (SWTPM protocol)   |  | (socket or TIS)         |  |
     or TIS shared memory   |  +------------+------------+  |
     or SPI/I2C TIS         |               |               |
           |                |  +------------v------------+  |
           +--------------->|  | FWTPM_ProcessCommand    |  |
                            |  | (fwtpm_command.c)       |  |
                            |  +------+-----------+------+  |
                            |         |           |         |
                            |  +------v-----+ +---v------+  |
                            |  | wolfCrypt  | | NV       |  |
                            |  | (RSA, ECC, | | backend  |  |
                            |  |  SHA, HMAC,| | (fwtpm_  |  |
                            |  |  RNG, AES) | |  nv.c)   |  |
                            |  +------------+ +----------+  |
                            +-------------------------------+
```

ソケットトランスポートと TIS トランスポートのどちらも、各コマンドを `FWTPM_ProcessCommand` に渡します。その後、コマンドハンドラが wolfCrypt と NV バックエンドを使用します。この流れは、スタンドアロンサーバーでも組み込み統合でも同じです。

**コンポーネント:**

| ファイル | 役割 |
|------|------|
| `fwtpm_command.c` | TPM 2.0 コマンドプロセッサとディスパッチテーブル |
| `fwtpm_io.c` | トランスポート層: SWTPM TCP ソケットプロトコル (swtpm 構成で有効になります。この構成を使用しないビルドでは TIS パスを使用します) |
| `fwtpm_nv.c` | NV ストレージ: ファイルベース (デフォルト)。HAL で抽象化されており、ライトワンスフラッシュ向けの組み込みアペンドオンリーモードを備えます |
| `fwtpm_tis.c` | TIS レジスタステートマシン (トランスポート非依存) |
| `fwtpm_tis_shm.c` | POSIX 共有メモリとセマフォによる TIS トランスポート |
| `fwtpm_main.c` | サーバーのエントリポイント、CLI 引数の解析 |
| `tpm2_util.c` | 共有ユーティリティ (ハッシュヘルパー、ForceZero、PrintBin) |
| `tpm2_packet.c` | TPM パケットのマーシャルとアンマーシャル |
| `tpm2_param_enc.c` | パラメータ暗号化 (XOR および AES セッション暗号化) |

## サポートされる TPM 2.0 コマンド

このセクションは代表的なコマンドを列挙したもので、網羅的ではありません。`PCR_Event`、`PCR_Allocate`、`ClockRateAdjust`、いくつかのポリシーコマンド、およびアルゴリズムに依存する一部のコマンドなど、サポートされているコマンドの一部は省略しています。ディスパッチテーブルの内訳は後述のコマンドカバレッジにあります。デフォルトのビルド (`FWTPM_NO_*` マクロを設定しない場合) には、以下のすべてのグループが含まれます。ゲートマクロを設定すると、そのグループのコマンドがディスパッチテーブル、`TPM2_GetCapability(TPM_CAP_COMMANDS)`、および `TPM_PT_TOTAL_COMMANDS` のカウントから除外されます。ゲートについては[ビルド](building.md)を参照してください。

### 起動とセルフテスト

| コマンド | 説明 |
|---------|-------------|
| `TPM2_Startup` | TPM を初期化 (SU_CLEAR または SU_STATE) |
| `TPM2_Shutdown` | 状態を保存し、電源オフに備える |
| `TPM2_SelfTest` | 最小限のセルフテスト: SHA-256 の既知解テストと RNG のチェック。ソースコードではこれを仕様非準拠としています。 |
| `TPM2_IncrementalSelfTest` | 空の to-do リストを返すだけの何もしないスタブ |
| `TPM2_GetTestResult` | セルフテストの結果を返す |

### 乱数生成

| コマンド | 説明 |
|---------|-------------|
| `TPM2_GetRandom` | ランダムバイトを生成 (1 回の呼び出しで最大 48) |
| `TPM2_StirRandom` | RNG の状態にエントロピーを追加 |

### ケイパビリティ

| コマンド | 説明 |
|---------|-------------|
| `TPM2_GetCapability` | TPM のプロパティ、アルゴリズム、ハンドルを照会 |

### 鍵管理

| コマンド | 説明 |
|---------|-------------|
| `TPM2_CreatePrimary` | 階層の下にプライマリ鍵を作成 |
| `TPM2_Create` | 親の下に子鍵を作成 |
| `TPM2_CreateLoaded` | 鍵の作成とロードを 1 つのコマンドで実行 |
| `TPM2_Load` | プライベート部とパブリック部から鍵をロード |
| `TPM2_LoadExternal` | 外部 (ソフトウェア) 鍵をロード |
| `TPM2_Import` | 外部でラップされた鍵をインポート |
| `TPM2_Duplicate` | 転送用に鍵をエクスポート (内側と外側のラッピング) |
| `TPM2_Rewrap` | 複製されたオブジェクトを古い親から新しい親へ再ラップ |
| `TPM2_FlushContext` | トランジェントオブジェクトまたはセッションをアンロード |
| `TPM2_ContextSave` | オブジェクトまたはセッションのコンテキストを保存 |
| `TPM2_ContextLoad` | 保存したコンテキストを復元 |
| `TPM2_ReadPublic` | ロード済みの鍵のパブリック領域を読み取り |
| `TPM2_ObjectChangeAuth` | 鍵の認可を変更 |
| `TPM2_EvictControl` | トランジェント鍵を永続化 (または削除) |
| `TPM2_HierarchyControl` | 階層を有効化または無効化 |
| `TPM2_HierarchyChangeAuth` | 階層の認可値を変更 |
| `TPM2_Clear` | ストレージプライマリシードを再生成し、オーナーとエンドースメントの認可およびポリシー状態をリセットして、対象となるオブジェクトを削除予定にする。プラットフォームシードとエンドースメントシードは再生成しない。 |
| `TPM2_ChangePPS` | プラットフォームプライマリシードを置換 |
| `TPM2_ChangeEPS` | エンドースメントプライマリシードを置換 |

### 暗号操作

| コマンド | 説明 |
|---------|-------------|
| `TPM2_Sign` | ロード済みの鍵でダイジェストに署名 |
| `TPM2_VerifySignature` | ロード済みの鍵に対して署名を検証 |
| `TPM2_RSA_Encrypt` | RSA 暗号化 (OAEP、PKCS1) |
| `TPM2_RSA_Decrypt` | RSA 復号 |
| `TPM2_EncryptDecrypt` | 対称鍵による暗号化と復号 |
| `TPM2_EncryptDecrypt2` | 対称鍵による暗号化と復号 (代替) |
| `TPM2_Hash` | ワンショットのハッシュ計算 |
| `TPM2_HMAC` | ワンショットの HMAC 計算 |
| `TPM2_ECDH_KeyGen` | 一時的な ECC 鍵ペアを生成 |
| `TPM2_ECDH_ZGen` | ECDH 共有秘密を計算 |
| `TPM2_ECC_Parameters` | ECC 曲線パラメータを取得 |
| `TPM2_TestParms` | アルゴリズムパラメータのサポートを検証 |

### ハッシュシーケンス

| コマンド | 説明 |
|---------|-------------|
| `TPM2_HashSequenceStart` | ハッシュシーケンスを開始 |
| `TPM2_HMAC_Start` | HMAC シーケンスを開始 |
| `TPM2_SequenceUpdate` | ハッシュまたは HMAC シーケンスにデータを追加 |
| `TPM2_SequenceComplete` | ハッシュまたは HMAC シーケンスを完了して結果を取得 |
| `TPM2_EventSequenceComplete` | ハッシュシーケンスを完了して PCR を拡張 |

### シーリング

| コマンド | 説明 |
|---------|-------------|
| `TPM2_Unseal` | シール済みオブジェクトからデータをアンシール |

### PCR (Platform Configuration Registers)

| コマンド | 説明 |
|---------|-------------|
| `TPM2_PCR_Read` | PCR の値を読み取り |
| `TPM2_PCR_Extend` | ダイジェストで PCR を拡張 |
| `TPM2_PCR_Reset` | リセット可能な PCR をリセット |

### クロック

| コマンド | 説明 |
|---------|-------------|
| `TPM2_ReadClock` | TPM クロックの値を読み取り |
| `TPM2_ClockSet` | TPM クロックを設定 |

### セッションと認可

| コマンド | 説明 |
|---------|-------------|
| `TPM2_StartAuthSession` | HMAC、ポリシー、またはトライアルセッションを作成 |

### ポリシー

| コマンド | 説明 |
|---------|-------------|
| `TPM2_PolicyGetDigest` | 現在のポリシーセッションダイジェストを取得 |
| `TPM2_PolicyRestart` | ポリシーセッションダイジェストをリセット |
| `TPM2_PolicyPCR` | ポリシーを PCR 値にバインド |
| `TPM2_PolicyPassword` | ポリシーにパスワードを含める |
| `TPM2_PolicyAuthValue` | ポリシーに認可値を含める |
| `TPM2_PolicyCommandCode` | ポリシーを特定のコマンドに制限 |
| `TPM2_PolicyOR` | ポリシー分岐の論理和 |
| `TPM2_PolicySecret` | シークレットによる認可 |
| `TPM2_PolicyAuthorize` | 署名鍵でポリシーを承認 |
| `TPM2_PolicyNV` | NV インデックスの比較に基づくポリシー |
| `TPM2_PolicyLocality` | ポリシーを特定のローカリティに制限 |
| `TPM2_PolicySigned` | 外部署名鍵でポリシーを認可 |

### ディクショナリアタック (DA) 保護

| コマンド | 説明 |
|---------|-------------|
| `TPM2_DictionaryAttackParameters` | `maxTries`、`recoveryTime`、`lockoutRecovery` を設定 |
| `TPM2_DictionaryAttackLockReset` | 失敗試行カウンタをリセット (lockoutAuth) |

fwTPM は、TPM 2.0 仕様 (Part 1、Section 19.8) をモデルとしたディクショナリアタック保護を実装しています。DA 保護されたエンティティの認可に失敗すると `failedTries` が増加します。`maxTries` に達すると、TPM は `TPM_RC_LOCKOUT` を返します。`failedTries` は失敗のたびに NV へ永続化されるため、電源の再投入でリセットすることはできません。

クロック HAL が登録されている場合 (`FWTPM_Clock_SetHAL`)、カウンタは `recoveryTime` 秒ごとに 1 回分ずつ自己回復し、非正常シャットダウンでは 1 回分のペナルティが加算されます。クロックのないビルドではどちらも適用されません。永続化された `failedTries` カウンタは自己回復せず、回復は `DictionaryAttackLockReset` または `Clear` のみで行われるため、通常の異常な電源断が積み重なってロックアウトに至ることはありません。

`lockoutAuth` の認可に失敗すると、ロックアウト階層がロックされます。クロック HAL のあるビルドでは、このロックは再起動後も維持され、`lockoutRecovery` 秒後に解除されます。ただし `lockoutRecovery` が 0 の場合 (再起動のみで回復) は除きます。クロックのないビルドでは、`lockoutAuth` の失敗によるロックは起動のたびに解除されます。クロック HAL がある場合、クロック HAL は起動からの経過ミリ秒を報告するため、このタイマーは再起動をまたいだ実時間ではなく、起動後の連続稼働時間を計測します。`lockoutRecovery` より短い間隔で再起動するデバイスでは、実効的な回復期間が延びます。

ゲートは 2 つあり、互いに独立しています。`lockoutAuth` の認可に失敗すると、以降の `lockoutAuth` の使用 (`DictionaryAttackLockReset`、`DictionaryAttackParameters`、およびロックアウト認可の `Clear`) がブロックされます。`maxTries` に達すると、DA 保護されたオブジェクト、NV インデックス、およびバインドされたエンティティの認可がブロックされ、TPM は `TPM_RC_LOCKOUT` を返します。プラットフォーム階層は常に退避経路となります。`TPM2_ClearControl(platformAuth, clearDisable=NO)` に続けて `TPM2_Clear(platformAuth)` を実行すれば、`disableClear` が設定されていても回復できます。`Startup` と `Shutdown` は DA によってゲートされることがないため、ロックアウト中でも再起動すれば常に回復できます。`noDA` が設定されたエンティティ (オブジェクトでは `TPMA_OBJECT_noDA`、NV インデックスでは `TPMA_NV_NO_DA`) はカウンタに影響せず、ロックアウト中も使用可能なままです。

`TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)` は、`TPM_PT_MAX_AUTH_FAIL`、`TPM_PT_LOCKOUT_INTERVAL`、`TPM_PT_LOCKOUT_RECOVERY`、`TPM_PT_LOCKOUT_COUNTER`、および `TPM_PT_PERMANENT` の `inLockout` ビットを報告します。

永続的なアカウンティングでは、DA 保護された認可の失敗ごとに (および起動ごとの最初の DA 保護された認可の使用時に) NV の FLAGS エントリを書き込みます。カウンタは `maxTries` にある間は増加しませんが、クロックによる自己回復でカウンタが下がることがあり、その場合は同じ起動中にさらに認可失敗と NV 書き込みが発生し得るため、起動ごとの書き込み回数に厳密な上限はありません。フラッシュを使用するターゲットでは、それでも摩耗が増え、認可失敗時のレイテンシが NV に律速されるため、NV バックエンドの選定時にこれを考慮してください。

起動後に DA 保護された (`noDA` でない) 認可を最初に使用すると、TPM によっては `daUsed` フラグを NV に永続化し、書き込み中は `TPM_RC_RETRY` ("同一のコマンドを再送せよ") を返すことがあります。TCG のアーキテクチャでは、これは実装方法の 1 つとして説明されており、すべての TPM に求められる要件ではありません。`FWTPM_DA_USED_RETRY` を指定してビルドすると、この動作をエミュレートし、クライアントの再送およびリトライ処理を検証できます。デフォルトではオフで、DA のアカウンティングと永続化はこの設定に関係なく有効です。`FWTPM_NO_DA` で DA ロジックをすべてコンパイル対象から外せます。

カバレッジ: `tests/fwtpm_unit_tests.c` の DA、noDA、ロックアウト、自己回復、永続化のユニットテスト、`examples/management/da_check` のエンドツーエンドサンプル (破壊的なロックアウトと回復のパスには `-lockout` を追加)、および `FWTPM_DA_USED_RETRY` ビルドに対して `TPM_RC_RETRY` のパスを検証する `tests/fwtpm_da_retry.sh` ハーネス。

### 不揮発性ストレージ (NV)

| コマンド | 説明 |
|---------|-------------|
| `TPM2_NV_DefineSpace` | NV インデックスを作成 |
| `TPM2_NV_UndefineSpace` | NV インデックスを削除 |
| `TPM2_NV_ReadPublic` | NV インデックスのパブリックメタデータを読み取り |
| `TPM2_NV_Write` | NV インデックスにデータを書き込み |
| `TPM2_NV_Read` | NV インデックスからデータを読み取り |
| `TPM2_NV_Extend` | NV インデックスを拡張 (ハッシュ拡張) |
| `TPM2_NV_Increment` | NV カウンタをインクリメント |
| `TPM2_NV_WriteLock` | NV インデックスを書き込みロック |
| `TPM2_NV_ReadLock` | NV インデックスを読み取りロック |
| `TPM2_NV_SetBits` | NV ビットフィールドインデックスにビットを OR |
| `TPM2_NV_ChangeAuth` | NV インデックスの認可値を変更 |

### アテステーションとクレデンシャル

| コマンド | 説明 |
|---------|-------------|
| `TPM2_Quote` | 署名付き PCR クォートを生成 |
| `TPM2_Certify` | ロード済みの鍵を証明 |
| `TPM2_CertifyCreation` | 鍵がこの TPM で作成されたことを証明 |
| `TPM2_GetTime` | TPM クロックの署名付きアテステーション |
| `TPM2_NV_Certify` | NV インデックスの内容を証明 |
| `TPM2_MakeCredential` | 鍵用のクレデンシャルブロブを作成 |
| `TPM2_ActivateCredential` | クレデンシャルブロブをアンラップ |

### 監査

| コマンド | 説明 |
|---------|-------------|
| `TPM2_SetCommandCodeAuditStatus` | 監査対象のコマンドまたは監査ハッシュアルゴリズムを選択 |
| `TPM2_GetCommandAuditDigest` | コマンド監査ダイジェストの署名付きアテステーション |
| `TPM2_GetSessionAuditDigest` | 監査セッションのダイジェストの署名付きアテステーション |

## コマンドカバレッジ

### 実装済み (Revision 1.38 のコマンドコード 107 個、および Version 184 での追加 8 個)

このページではコマンド名ではなくコマンドコードを数え、標準の合計から `TPM_CC_Vendor_TCG_Test` を除外しています。Revision 1.38 は 112 個の標準コマンドコードを定義しています。RSA、ECC、AES、およびすべての機能グループを有効にした場合、ディスパッチテーブルにはそのうち 107 個が含まれ、これは Revision 1.38 の約 96% にあたります。Version 184 での追加が 8 個、Version 185 のポスト量子コマンドがさらに 8 個加わります。エントリ数を 125 にするには、`WOLFTPM_SPDM` (コマンド 1 個、`PolicyTransportSPDM` が追加されます) とテスト専用のベンダーコマンドも必要です。

**コアセット、ゲートされない (36 コマンド):**
Startup, Shutdown, SelfTest, IncrementalSelfTest, GetTestResult, GetRandom, StirRandom, GetCapability, TestParms, PCR_Read, PCR_Extend, PCR_Reset, PCR_Event, PCR_Allocate, PCR_SetAuthPolicy, PCR_SetAuthValue, CreatePrimary, FlushContext, ReadPublic, Clear, ClearControl, ChangeEPS, ChangePPS, HierarchyControl, HierarchyChangeAuth, SetPrimaryPolicy, EvictControl, Create, ObjectChangeAuth, Load, Sign, VerifySignature, StartAuthSession, Unseal, LoadExternal, CreateLoaded

これらはすべてのビルドに含まれます。

**オプションのベンダーコマンド (デフォルトではオフ、`WOLFTPM_FWTPM_TCG_TEST`):**
Vendor_TCG_Test

**アルゴリズムに依存 (`NO_RSA`、`HAVE_ECC`、`NO_AES`):**
RSA_Encrypt, RSA_Decrypt, ECDH_KeyGen, ECDH_ZGen, ECC_Parameters, EC_Ephemeral, ZGen_2Phase, Commit, EncryptDecrypt, EncryptDecrypt2

**機能マクロに依存:**

- `FWTPM_NO_POLICY`: PolicyGetDigest, PolicyRestart, PolicyPCR, PolicyPassword, PolicyAuthValue, PolicyCommandCode, PolicyOR, PolicySecret, PolicyAuthorize, PolicyLocality, PolicySigned, PolicyNV, PolicyPhysicalPresence, PolicyCpHash, PolicyNameHash, PolicyDuplicationSelect, PolicyNvWritten, PolicyTemplate, PolicyCounterTimer, PolicyTicket, PolicyAuthorizeNV, PolicyCapability (Version 184), PolicyParameters (Version 184) (23 コマンド)。条件付きの `PolicyTransportSPDM` コマンドもゲートします。
- `FWTPM_NO_NV`: NV_DefineSpace, NV_UndefineSpace, NV_UndefineSpaceSpecial, NV_ReadPublic, NV_Write, NV_Read, NV_Extend, NV_Increment, NV_WriteLock, NV_ReadLock, NV_SetBits, NV_ChangeAuth, NV_GlobalWriteLock, NV_ReadPublic2 および NV_DefineSpace2 (Version 184) および SetCapability (Version 184) (16 コマンド)。ポリシーが有効な場合は PolicyNV と PolicyAuthorizeNV もゲートし、`FWTPM_CTX` からメモリ内の NV インデックススロットを削除します。NV_Certify は `FWTPM_NO_ATTESTATION` に加えて `FWTPM_NO_NV` でもゲートされます。
- `FWTPM_NO_ATTESTATION`: Quote, Certify, CertifyCreation, GetTime, NV_Certify (NV_Certify は `FWTPM_NO_NV` でも削除されます)。`FWTPM_NO_AUDIT` も設定します。
- `FWTPM_NO_AUDIT`: SetCommandCodeAuditStatus, GetCommandAuditDigest, GetSessionAuditDigest (3 コマンド)。コマンド監査とセッション監査の追跡、および `FWTPM_CTX` の監査状態も削除します。
- `FWTPM_NO_CREDENTIAL`: MakeCredential, ActivateCredential
- `FWTPM_NO_DA`: DictionaryAttackLockReset, DictionaryAttackParameters (2 コマンド)
- `FWTPM_NO_PARAM_ENC`: コマンドおよびレスポンスパラメータの暗号化と復号を無効にします。セッションは HMAC 認可として引き続き機能しますが、暗号化トランスポートは無効になります。AES-CFB と XOR のパラメータ暗号化を削除することでコードサイズを削減します。
- `FWTPM_NO_KEY_MIGRATION`: Import, Duplicate, Rewrap (3 コマンド)。Create と Load が使用する共有の鍵ヘルパーは残ります。
- `FWTPM_NO_ECDH`: ECDH_KeyGen, ECDH_ZGen, EC_Ephemeral, ZGen_2Phase, ECC_Parameters (5 コマンド)。ECDSA の署名と検証は残ります。`FWTPM_CTX` から `ecEphemeral*` のコミット状態も削除します。
- `FWTPM_NO_HASH_CMDS`: Hash, HMAC, HMAC_Start, HashSequenceStart, SequenceUpdate, SequenceComplete, EventSequenceComplete (7 コマンド)。`WOLFTPM_MLDSA` がビルドされている場合、ML-DSA の検証シーケンスがメッセージを SequenceUpdate 経由でストリーミングするため、SequenceUpdate のみが残ります。SequenceComplete は共有されません。ML-DSA のシーケンスは SignSequenceComplete と VerifySequenceComplete で完了するため、ゲートされたビルドで SequenceComplete を公開すると、決して成功しないコマンドを公開することになります。また、`FWTPM_CTX` からインスタンスごとのハッシュシーケンススロット (`hashSeq[FWTPM_MAX_HASH_SEQ]`) も削除します。
- `FWTPM_NO_CONTEXT`: ContextSave, ContextLoad (2 コマンド)。FlushContext は残ります。`FWTPM_CTX` から起動ごとのコンテキスト保護鍵と保存済みコンテキストのリプレイリストも削除します。
- `FWTPM_NO_SYM_ENCRYPT`: EncryptDecrypt, EncryptDecrypt2 (2 コマンド)。`NO_AES` の内側にネストされます。AES 自体は、セッションパラメータ暗号化、AES-GCM、および (`FWTPM_NO_CONTEXT` も設定されていない場合は) コンテキスト保護のために残ります。
- `FWTPM_NO_CLOCK`: ReadClock, ClockSet, ClockRateAdjust (3 コマンド)。GetTime はこのフラグではなく `FWTPM_NO_ATTESTATION` の対象です。
- `FWTPM_NO_ECC_ENCRYPT`: ECC_Encrypt, ECC_Decrypt (2 コマンド、Version 184)。`FWTPM_NO_ZGEN_2PHASE` と同じ条件で、wolfCrypt が RNG でブラインドされた ECC スカラー倍算をエクスポートしない場合は自動的に設定されます。
- `FWTPM_NO_ECSCHNORR`: EC Schnorr (`TPM_ALG_ECSCHNORR`) の署名と検証。コマンドは削除されません。wolfSSL が `WOLFSSL_PUBLIC_ECC_ADD_DBL`、`WOLFSSL_PUBLIC_MP`、`ECC_SHAMIR` を定義しない場合、および `WOLFSSL_SP_MATH` の場合は自動的に設定されます。
- `FWTPM_NO_ECDAA`: Commit (1 コマンド) と、ECDAA (`TPM_ALG_ECDAA`) の署名およびアテステーション。`FWTPM_CTX` からコミット状態も削除します。wolfSSL が `WOLFSSL_PUBLIC_ECC_ADD_DBL` と `WOLFSSL_PUBLIC_MP` の両方を定義しない場合は自動的に設定されます。wolfCrypt にはペアリング対応の曲線 (BN 曲線) がないため、ECDAA は NIST 曲線でのみ動作します。コミット状態はメモリ上にのみ保持されます。未使用のコミットは最大 64 個で、それぞれ 1 回だけ署名に使用でき、fwTPM を再起動すると、その後が TPM Resume であっても失われます。
- `FWTPM_NO_READONLY`: ReadOnlyControl (1 コマンド、Version 184)。ディスパッチャの読み取り専用強制、条件付きの NV チェック、`TPMA_STARTUP_CLEAR` の `readOnly` ビット、および `FWTPM_CTX` の `readOnly` フィールドも削除します。
- `FWTPM_NO_PP`: PolicyPhysicalPresence と物理プレゼンスの強制。物理プレゼンス HAL、プラットフォームラッチ、および `FWTPM_PP_SetHAL` を削除します。

これらのゲートは独立しており、意図的に包括的なマクロは用意されていません。fTPM に不要なグループだけを正確に選択してください。すべてのゲートを適用すると、常に存在する 36 個のコアコマンドと、アルゴリズム構成によって残るコマンドだけが残ります (NV を残すか、`FWTPM_NO_NV` を追加して NV も削除する)。具体的な選択例については、`wolftpm-examples` リポジトリの MicroBlaze V サンプル ([使用方法](usage.md)に記載) を参照してください。

### 未実装コマンド

#### Revision 1.38 ベースライン (未実装のコマンドコード 5 個)

中程度 (処理はやや複雑で、既存のインフラを土台にできる):

| コマンド | 仕様セクション | 難易度 | 備考 |
|------------------------------------------|--------|--------|------------------------------------------|
| `TPM2_PP_Commands` | 26.2 | 中 | 物理プレゼンスコマンドのリストを管理。PP コマンドのビットマップが必要 |

高 (複雑な暗号処理または新しいサブシステムが必要):

| コマンド | 仕様セクション | 難易度 | 備考 |
|------------------------------------------|--------|--------|------------------------------------------|
| `TPM2_SetAlgorithmSet` | 26.3 | 高 | ベンダー固有のアルゴリズム設定。実装されることはまれで、TPM_RC_COMMAND_CODE を返してもよい |
| `TPM2_FieldUpgradeStart` | 27.2 | 高 | ファームウェアアップグレードの開始。ベンダー固有で、安全な更新基盤が必要 |
| `TPM2_FieldUpgradeData` | 27.3 | 高 | ファームウェアアップグレードのデータブロック。ベンダー固有 |
| `TPM2_FirmwareRead` | 27.4 | 高 | バックアップ用にファームウェアを読み取り。ベンダー固有 |

#### Revision 1.59 での追加 (新しいコマンドコード 5 個)

`TPM2_MAC` はコマンドコード 0x155 を `TPM2_HMAC` と共有し、`TPM2_MAC_Start` は 0x15B を `TPM2_HMAC_Start` と共有しているため、新しいコードは追加されません。ソースコードには HMAC 形式のみが見られ (CMAC の処理は見つかりませんでした)、対称鍵による MAC 形式がサポートされているかどうかは確認できていません。

| コマンド | 仕様セクション | 難易度 | 備考 |
|------------------------------------------|--------|--------|------------------------------------------|
| `TPM2_MAC` | 15.6 | 中 | ブロック暗号 MAC (CMAC)。HMAC に似ているが対称鍵を使用。wolfCrypt の CMAC が必要 |
| `TPM2_MAC_Start` | 17.3 | 中 | MAC シーケンスを開始。CMAC 向けに HMAC_Start と対をなす |
| `TPM2_CertifyX509` | 18.8 | 高 | 部分的な X.509 証明書を生成。複雑な ASN.1 構築が必要で、呼び出し側が tbsCert テンプレートを提供する。Version 184 で非推奨 |
| `TPM2_AC_GetCapability` | 32.2 | 高 | Version 184 で非推奨。アタッチされたコンポーネントのケイパビリティ照会。ハードウェア固有で、ソフトウェア TPM ではほとんど不要 |
| `TPM2_AC_Send` | 32.3 | 高 | Version 184 で非推奨。アタッチされたコンポーネントへのデータ送信。ハードウェア固有 |
| `TPM2_Policy_AC_SendSelect` | 32.4 | 中 | Version 184 で非推奨。AC_Send 用のポリシー。他のポリシーコマンドと同様 |
| `TPM2_ACT_SetTimeout` | 33.2 | 中 | 認証付きカウントダウンタイマーを設定。ACT の状態とタイマー基盤が必要 |

#### Version 184 での追加 (コマンドコード 9 個、未実装なし)

Version 184 では、`CreateLoaded`、`AC_GetCapability`、`AC_Send`、`Policy_AC_SendSelect`、`CertifyX509` が非推奨とされています。`CreateLoaded` はここでは引き続き実装されています。

9 個の追加はすべて実装済みです。`TPM2_ECC_Encrypt` と `TPM2_ECC_Decrypt` は、RNG でブラインドされた ECC 点スカラー倍算をエクスポートする wolfSSL を必要とし、`TPM2_NV_DefineSpace2` は通常と外部のインデックスを受け付けます。後述の「ECC 暗号化」および「外部 NV インデックス」を参照してください。

#### 条件付きで実装

`TPM2_PolicyTransportSPDM` は、`WOLFTPM_SPDM` が有効な場合は常にハンドラとディスパッチテーブルのエントリを持ち、`FWTPM_NO_POLICY` によって削除されます。未実装ではありません。[SPDM レスポンダ](spdm.md)を参照してください。

`TPM2_ReadOnlyControl`、`TPM2_SetCapability`、`TPM2_NV_ReadPublic2`、`TPM2_PolicyCapability`、`TPM2_PolicyParameters` は実装済みです。後述の「読み取り専用モード」および「設定可能な機能構成」を参照してください。

### カバレッジのまとめ

8 つの Version 185 PQC コマンド (`TPM2_Encapsulate`、`TPM2_Decapsulate`、`TPM2_SignDigest`、`TPM2_VerifyDigestSignature`、`TPM2_SignSequenceStart`、`TPM2_SignSequenceComplete`、`TPM2_VerifySequenceStart`、`TPM2_VerifySequenceComplete`) は、`--enable-pqc` の下で実装されています。これらのコマンドの PQC 限定の制約については、[ポスト量子サポート](post-quantum.md)を参照してください。

| 仕様バージョン | コマンドコード総数 | 実装済み (デフォルトビルド) | 未実装 | カバレッジ |
|-------------|---------------------|-----------------------------|---------|----------|
| Revision 1.38 | 112 | 107 | 5 | 96% |
| Revision 1.59 | 117 | 107 | 10 | 91% |
| Version 184 | 126 | 115 | 11 | 91% |
| Version 185 | 134 | 123 | 11 | 92% |

実装済みの数は、RSA、ECC、AES、およびすべての機能グループが有効 (`FWTPM_NO_ECDAA` に記載の wolfSSL オプションと `HAVE_X963_KDF` を含む) で、SPDM、PQC (Version 185 の行を除く)、およびベンダーテストコマンドが無効であることを前提としています。`WOLFSSL_PUBLIC_ECC_ADD_DBL` のない wolfSSL では、`Commit`、`EC_Ephemeral`、`ZGen_2Phase`、`ECC_Encrypt`、`ECC_Decrypt` の 5 個のコマンドが除外されます。このマクロがない場合、または `FWTPM_NO_ZGEN_2PHASE` と `FWTPM_NO_ECC_ENCRYPT` の両方を設定した場合、`ECDH_KeyGen` と `ECDH_ZGen` は同じ乗算を使用するため、共有点の x 座標のみを返し、y は空になります。`WOLFTPM_SPDM` を有効にすると `PolicyTransportSPDM` が加わります (実装済みのコードが 1 個増えます)。Version 185 の行には 8 個の PQC コマンドが含まれます。

既知の制限: `TPM2_SelfTest` は最小限のスモークテストで、`TPM2_IncrementalSelfTest` はスタブです (前述のとおり)。また、保存したコンテキストは fwTPM の再起動後には使用できません (ライフサイクルのセクションを参照)。上記のコマンドカバレッジを、TCG 仕様への完全な準拠を示すものと解釈しないでください。

## 読み取り専用モード (Version 184)

デフォルトで有効です。機能全体をコンパイル対象から外すには `FWTPM_NO_READONLY` を定義してください。[ビルド](building.md)を参照してください。

`TPM2_ReadOnlyControl` はプラットフォーム認可を必要とし、1 個の `TPMI_YES_NO` を取ります。状態は `TPMA_STARTUP_CLEAR` の `readOnly` ビット (ビット 4) として報告され、`TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, TPM_PT_STARTUP_CLEAR)` で読み取れます。

このモードが有効な間、ディスパッチャは Part 3 Table 190 で許可されないとされているコマンドすべてを `TPM_RC_READ_ONLY` で拒否します。拒否は認可処理より前に行われるため、拒否されたコマンドがディクショナリアタックの試行回数やセッションを消費することはありません。本実装が持つコマンドのうち、拒否される対象は Create, CreateLoaded, ObjectChangeAuth, CreatePrimary, HierarchyControl, SetPrimaryPolicy, ChangePPS, ChangeEPS, Clear, ClearControl, HierarchyChangeAuth, EvictControl, PCR_Allocate, PCR_SetAuthPolicy, PCR_SetAuthValue, DictionaryAttackParameters, ClockSet, ClockRateAdjust, SetCapability, NV_DefineSpace, NV_DefineSpace2, NV_UndefineSpace, NV_UndefineSpaceSpecial, NV_Increment, NV_GlobalWriteLock, NV_ChangeAuth です。

`NV_Write`、`NV_Extend`、`NV_SetBits`、`NV_WriteLock`、`NV_ReadLock` は全面的な拒否ではなく条件付きです。`TPMA_NV_ORDERLY` と `TPMA_NV_CLEAR_STCLEAR` の両方を指定して定義されたインデックスに対してのみ成功します。これにより、変更がこのモードを解除する電源サイクルを越えて残ることはありません。それ以外のインデックスでは `TPM_RC_READ_ONLY` を返します。この組み合わせを持つカウンタインデックスも対象です。`Startup(CLEAR)` はカウンタの `TPMA_NV_WRITTEN` をクリアしないため、`TPMA_NV_WRITEDEFINE` のカウンタに対するロックは二度と解除されません。`NV_Increment` は、TPM が全インデックスで 1 個のグローバルなインクリメントカウンタを保持しているため、どのインデックスに対しても拒否されます。読み取り、暗号演算、PCR の拡張、署名、Quote、コンテキストの保存と読み込みは引き続き利用できます。

Table 190 では `TPM2_PolicySecret` も、認可を与えるエンティティが PIN Pass/Fail の NV インデックスでないことを条件としています。本実装ではこのケースは発生しません。`TPM2_NV_DefineSpace` は `TPM_NT_ORDINARY`、`TPM_NT_COUNTER`、`TPM_NT_BITS`、`TPM_NT_EXTEND` のみを受け付けるため PIN インデックスを定義できず、そのためのチェックは実装していません。

このビットは TPM Reset および TPM Restart で CLEAR となり、TPM Resume では保持されます。フラグバイトに空きビットがないため、このビットは NV の正常シャットダウンマーカーに格納されます。そのため正常な `Shutdown(STATE)` とプロセスの再起動を越えて保持されます。このマーカーは 4 バイト目が追加されます。古いファームウェアは長くなったレコードを拒否します。これはこのマーカーに対する過去 2 回の拡張と同じダウングレード時の考慮事項です。

## ECC 暗号化 (Version 184)

`TPM2_ECC_Encrypt` と `TPM2_ECC_Decrypt` は、TPM 2.0 Part 1 Annex C.2.4 に示された GB/T 32918.4-2016 を実装します。Annex C はこれを任意の ECC 鍵に一般化しています。`TPM2_ECC_Decrypt` は `restricted` が CLEAR かつ `decrypt` が SET であることを要求しますが、Part 3 Sec.14.8.1 は `TPM2_ECC_Encrypt` について、公開領域のみがロードされている場合があるため TPM はこの鍵の `objectAttributes` を検証しないと述べています。一時的な公開点が `C1` として返され、平文は共有点の両座標から導出した鍵ストリームでマスクされ、完全性値は `C3 = H(x2 || M || y2)` です。

Annex C は `TPM_ALG_KDF2` のみをサポートすると述べているため、それ以外の KDF スキームは `TPM_RC_SCHEME` を返します。ISO/IEC 18033-2 の KDF2 は SharedInfo が空の X9.63 と同一なので、`wc_X963_KDF` がそのまま使用でき、新しいプリミティブは不要です。`C3` は暗号文ではなく平文を対象とするため、復号ではまず平文を復元し、完全性値を検証してから結果を返します。復号にはさらに decrypt が SET である必要があり、鍵の曲線上にない点は `TPM_RC_ECC_POINT` で拒否されます。

両コマンドは x 座標だけでなく共有点の全体を必要とするため、`TPM2_ZGen_2Phase` と同じ RNG ブラインド付き乗算を使用します。この API は wolfSSL が `WOLFSSL_PUBLIC_ECC_ADD_DBL` (`--enable-wpas` で設定されます) でビルドされた場合にのみエクスポートされます。マスク導出には `wc_X963_KDF` も必要で、wolfCrypt はこれを `HAVE_X963_KDF` のもとでのみ宣言します。いずれかのマクロがない場合は `FWTPM_NO_ECC_ENCRYPT` が自動的に設定されてコマンドが存在しなくなるため、ブラインドなしの乗算に暗黙的にフォールバックすることはありません。fwTPM が対応しているハッシュであっても KDF 側で拒否されることがあります。`wc_X963_KDF` が SHA-3 を受け付けるのは十分に新しい wolfSSL の場合のみで、FIPS ビルドでは決して受け付けません。この場合は `TPM_RC_HASH` として現れます。

## 設定可能な機能構成 (Version 184)

`TPM2_SetCapability` は、1 回の呼び出しごとに 1 個の `TPMS_TAGGED_CONFIG` を書き込みます。必要な認可はケイパビリティのビット 27:24 で決まり (Part 2 Section 6.12.1, v1.85 では Table 26, v1.84 では Table 28)、`TPM_CAP_CONFIGS` ではプラットフォーム認可です。Part 2 Table 137 が `TPMU_SET_CAPABILITIES` の定義を TCG のレジストリに委ねているため、規範的なメンバー一覧が存在しません。そのため受け付けるケイパビリティは `TPM_CAP_CONFIGS` (`0x81C90001`) のみで、これは wolfTPM のクライアント側が既に送信している構造と一致します。`TPMI_RH_HIERARCHY_AUTH+` に含まれない `authHandle` は認可処理より前にハンドル 1 の `TPM_RC_VALUE` を返し、それ以外の階層は `TPM_RC_AUTH_TYPE` を返します。それ以外のケイパビリティ、認識できない `TPM_PT_CONFIG_*`、および `lock` が既に SET されている構成への書き込みはパラメータ 1 の `TPM_RC_VALUE` を返します。最後のケースを区別できる `TPM_RC_LOCKED` は存在しません。物理的プレゼンスのコマンド一覧は実装していないため、本コマンドのプラットフォーム認可で物理的プレゼンスが求められることはありません。ただし認可ポリシーでは `TPM2_PolicyPhysicalPresence` を引き続き使用できます。

本コマンドには `{NV}` が付いており、ライフタイムロックはそれを設定したコンテキストより長く保持されなければなりません。そのため `FWTPM_NO_NV` が定義されている場合は、保存できないロックを受け付けるのではなく、コマンド自体をコンパイル対象から除外します。このとき `TPM_CC_SetCapability` は `TPM_CAP_COMMANDS` に現れず、ディスパッチャは `TPM_RC_COMMAND_CODE` を返します。

4 個の構成 (`ENCRYPTDECRYPT2`、`CHANGEEPS`、`TPMID_NV`、`SPDM_PSK`) は `enable` と `lock` のフラグとともに保存され、専用の NV ジャーナルタグで永続化され、`TPM2_GetCapability(TPM_CAP_CONFIGS)` によって `TPML_TAGGED_CONFIG` として報告されます。`lock` は部品の寿命にわたって有効で、`TPM2_Clear` を越えて保持されます。この永続性は NV ジャーナルによるものです。`FWTPM_NO_NV` ビルドでは構成はコンテキスト内にのみ存在するため、`lock` はコンテキストを越えて保持されません。

これらの構成は記録および報告されますが、コマンドの利用可否をゲートするものではありません。本実装は機能セットをビルド時に `FWTPM_NO_*` マクロで選択します。構成の状態は、実行時のスイッチではなくプロビジョニングのメタデータとして扱ってください。

## 外部 NV インデックス (Version 184)

`TPM2_NV_DefineSpace2` は通常 (`TPM_HT_NV_INDEX`) と外部 (`TPM_HT_EXTERNAL_NV`、`0x11xxxxxx`) のインデックスを定義します。fwTPM には TPM の外部のメモリがないため、外部インデックスも NV ジャーナルに保存され、通常のインデックスと同じ方法で保護されます。公開領域は `TPMS_NV_PUBLIC_EXP_ATTR` で、その 64 ビットの `TPMA_NV_EXP` はビット 31:0 に `TPMA_NV` のビットを持ちます。拡張ビット (`ENCRYPTION`、`INTEGRITY`、`ANTIROLLBACK`) には動作が定義されていないため、ビット 63:32 のいずれかが設定されているとリファレンスコードと同様にパラメータ 2 の `TPM_RC_ATTRIBUTES` を返します。`TPM_HT_PERMANENT_NV` セレクタは `TPM_RC_HANDLE` を返し、セレクタが示す範囲外のインデックスは `TPM_RC_VALUE` を返します。

`TPM2_NV_ReadPublic2` は `TPMS_NV_PUBLIC_EXP_ATTR` を返し、Name は 64 ビットの属性を含む `nameAlg || H(TPMS_NV_PUBLIC_EXP_ATTR)` です。`TPM2_NV_ReadPublic` には外部インデックス用の形式がないため、`TPM_RC_HANDLE` を返します。NV の読み取り、書き込み、ロック、定義解除の各コマンド、`TPM2_NV_Certify`、`TPM2_PolicyNV`、`TPM2_PolicyAuthorizeNV` は外部インデックスを受け付けます。認可は Part 2 Table 69 に従います。`TPMI_RH_NV_AUTH` には `TPM_RH_OWNER`、`TPM_RH_PLATFORM` と通常の範囲しか含まれないため、外部インデックスはオーナーまたはプラットフォーム認可で使用し、インデックス自身を `authHandle` にするとハンドル 1 の `TPM_RC_VALUE` を返します。したがって `TPMA_NV_AUTHREAD`、`AUTHWRITE`、`POLICYREAD`、`POLICYWRITE` のアクセスのみで定義した外部インデックスは読み書きできません。

永続インデックス (`TPM_HT_PERMANENT_NV`、`0x12xxxxxx`) はプラットフォーム仕様のみが割り当てるため、定義されるものはありません。永続ハンドルは NV コマンドのハンドルタイプとしては正しく、`TPM_RC_HANDLE` を返します。ただし 2 つの undefine コマンドは `TPMI_RH_NV_DEFINED_INDEX` を受け取るため、`TPM_RC_VALUE` を返します。`TPM2_GetCapability(TPM_CAP_HANDLES)` は `0x11000000` から外部インデックスを列挙し、`0x12000000` からは空のリストを返します。

外部インデックスのレコードは専用の NV ジャーナルタグを使用します。外部インデックスに対応していないビルドはジャーナルの読み込み時にこのタグをスキップするため、そのインデックスは見えず、次の完全な保存でレコードは削除されます。

## 起動とシャットダウンのライフサイクル

1. **初回起動:** `FWTPM_NV_Init` が NV ファイルを見つけられない場合、ランダムな階層シードを生成し、初期状態を保存します。
2. **`TPM2_Startup(SU_CLEAR)`:** トランジェントオブジェクトとセッションをフラッシュし、PCR をリセットします。ほとんどの TPM コマンドよりも前に必要です。`TPM2_GetCapability` は `Startup` の前でも受け付けられます。
3. **通常動作:** コマンドは `FWTPM_ProcessCommand` を通じて処理されます。
4. **`TPM2_Shutdown`:** NV の状態を保存しますが、"started" フラグはクリアしません。TPM は論理的に電源オンのままです。
5. **サーバーの再起動** (プロセスの終了と再起動) が電源の再投入に相当します。`TPM2_Startup` を再度呼び出せるのは、電源の再投入後のみです。

すでに起動済みの TPM に対して `TPM2_Startup` を呼び出すと、`TPM_RC_INITIALIZE` が返されます。

`Startup(SU_STATE)` は、`Shutdown(SU_STATE)` が NV に保存した状態 (PCR を含む) を再開します。対応する `Shutdown(SU_STATE)` がない場合はパラメータ 1 の `TPM_RC_VALUE` を返すため、代わりに `Startup(SU_CLEAR)` が必要です。`TPM2_Startup` は毎回、ロード済みのトランジェントオブジェクト、セッション、シーケンスをフラッシュします。

既知の制限: `TPM2_ContextSave` のデータを保護する鍵はメモリ上にのみ保持され、fwTPM プロセスの起動時に再生成されます。そのため、再起動前に保存したオブジェクトやセッションのコンテキストは、再起動後に `Startup(SU_STATE)` を実行した場合でもロードできません。

## プライマリ鍵の導出

プライマリ鍵は、この実装に固有の KDFa ベースの式を用いて、階層シードから決定論的に導出されます。同じシード、同じパブリックテンプレート、同じ `sensitiveCreate.data` からは、常に同じ鍵が生成されます。プライマリオブジェクトの作成については、Revision 1.38 の Clause 27 で説明されています。

- **RSA:** 素数 p と q は、ラベル `"RSA p"` と `"RSA q"` を用いた反復的な KDFa、素数判定、CRT 計算によって導出されます。
- **ECC:** 秘密スカラー d は `KDFa(nameAlg, seed, "ECC", hashUnique, counter)` で導出され、公開点は Q = d*G です。
- **KEYEDHASH と SYMCIPHER:** 鍵バイト列は `KDFa(nameAlg, seed, label, hashUnique)` で導出されます。KEYEDHASH では、空でない `sensitiveCreate.data` はそのまま使用され、導出されません。
- **hashUnique:** `H(sensitiveCreate.data || inPublic.unique)` です。`sensitiveCreate.data` は `hashUnique` とキャッシュダイジェストに入力されるため、値が異なれば鍵も異なります。

プライマリ鍵キャッシュ (テンプレートの SHA-256、`FWTPM_MAX_PRIMARY_CACHE` スロット) により、`CreatePrimary` を繰り返し呼び出した場合でも、コストの高い RSA 鍵の再導出を避けられます。

階層シードは `ChangePPS` (プラットフォーム) と `ChangeEPS` (エンドースメント) で管理されます。`Clear` はオーナー (ストレージプライマリ) シードを再生成し、エンドースメントの認可とポリシー状態をリセットしますが、エンドースメントシードとプラットフォームシードは変更しません。エンドースメントシードを置換するには `ChangeEPS` を使用してください。ヌルシードは `Startup(CLEAR)` のたびに再ランダム化されます。ポスト量子のプライマリ鍵については、[ポスト量子サポート](post-quantum.md)を参照してください。

## 関連項目

- [ビルド](building.md)
- [使用方法](usage.md)
- [HAL と移植](hal-and-porting.md)
- [セキュリティ](security.md)
- [ポスト量子サポート](post-quantum.md)
- [SPDM レスポンダ](spdm.md)
- [ポスト量子 (ライブラリ全体)](../post-quantum.md)
- [SPDM (ライブラリ全体)](../spdm.md)
