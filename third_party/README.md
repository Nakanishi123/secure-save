# 依存ソースの管理

ビルドで使用するソースは下記の固定バージョンから取得しています。CMake はチェックアウト内のファイルからオブジェクトを作り、SaveData の静的アーカイブに組み込みます。

| ライブラリ | バージョン／格納先 | 固定 Git コミット | 公式配布アーカイブの SHA-256 | ライセンス |
|---|---|---|---|---|
| Monocypher | 4.0.3 ／ `monocypher/` | `ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f` | `8cc9bc341a66249016db9bd70e9142d8d0aef9945973744b1ac05dbc55d8ee66` | CC0-1.0 を選択。BSD-2-Clause とのデュアルライセンス |
| LZMA SDK | 26.06 ／ `lzma2606/` | `d3296e39e1f1f92c7b41c0c3848e65640428d42d`（7-Zip の配布タグ） | `1d9da340870b12712e9068be178a4436fbad785486b62aed6e2aa88ea1e3bb65` | Public Domain |
| libmceliece | 20260622 ／ `libmceliece-20260622/` | リリースアーカイブで固定 | `a30b93fcc51281881a31007c0b82cdfaff532a9d2dba87c7f99760f1f83266b7` | Public Domain（CC0-1.0 などの代替条項あり） |

配布元と取得用 URL

- Monocypher の公式 Git リポジトリのタグ `4.0.3` を Git サブモジュールとして参照しています。[Git リポジトリ](https://github.com/LoupVaillant/Monocypher)、[公式アーカイブ](https://monocypher.org/download/monocypher-4.0.3.tar.gz)
- LZMA SDK は 7-Zip 公式 SDK ページが案内しているリリースを展開しました。[SDK ページ](https://www.7-zip.org/sdk.html)、[公式アーカイブ](https://github.com/ip7z/7zip/releases/download/26.06/lzma2606.7z)
- libmceliece は公式のリリース tarball を展開しました。[配布元](https://lib.mceliece.org/download.html)、[公式アーカイブ](https://lib.mceliece.org/libmceliece-20260622.tar.gz)、[ライセンス](https://lib.mceliece.org/license.html)

## 組み込み対象と変更

### Monocypher

`src/monocypher.c` と `src/optional/monocypher-ed25519.c` を C としてコンパイルします。後者の使用目的は HKDF-SHA512 です。ソースは無改変で、シンボル名の衝突を防ぐプレフィックスは CMake がビルド時に適用します。使用する 2 ファイルのライセンスは [LICENCE.md](monocypher/LICENCE.md) とソースの先頭に記載されています。

### LZMA SDK

`C/LzmaEnc.c`、`C/LzmaDec.c`、`C/LzFind.c` と関連ヘッダーを使用します。`Z7_ST` でシングルスレッドにし、SDK の `LzmaEncode`、`LzmaDecode` とメモリアロケーター用コールバックを使用します。SDK 配布物に含まれる `bin/` は Git 管理とビルドから除外しています。ライセンスは [DOC/lzma-sdk.txt](lzma2606/DOC/lzma-sdk.txt) に記載されています。

[パッチ](../patches/lzma/0001-scalar-memory-only-build.patch)は `C/LzFind.c` と `C/CpuArch.h` の 2 ファイルを変更します。`SAVEDATA_LZMA_SCALAR` で実行時 CPU 検出と可変ディスパッチ状態を外し、C で非整列ポインターを逆参照する経路を避けます。`CpuArch.c` は組み込まず、既存のスカラー処理とバイト単位の読み書きを使用します。

### libmceliece

`crypto_kem/348864/vec` と一部の共通ソースを使用します。依存する SHAKE256、bitwrite16、整数ソートと cryptoint はこの配布物に含まれるものをコンパイルします。共通ファイルを参照する upstream シンボリックリンクは、CMake が元の実ファイルをビルドディレクトリへコピーすることで扱います。librandombytes、CPU 検出、ランタイムディスパッチ、CLI はビルド対象外です。ライセンスは [doc/license.md](libmceliece-20260622/doc/license.md) と [cryptoint/LICENSE](libmceliece-20260622/cryptoint/LICENSE) に記載されています。

[パッチ](../patches/libmceliece/0001-embed-348864.patch)の変更内容は以下のとおりです。

- `crypto_kem/348864/vec/{operations.h,kem_keypair.c,kem_enc.c,encrypt.h,encrypt.c}` は外部 RNG の関数ポインターとコンテキストを受け取り、失敗を直ちに上位へ返します。
- `crypto_kem/348864/vec/{kem_keypair.c,kem_enc.c,kem_dec.c,encrypt.c,controlbits.c,pk_gen.c,sk_gen.c,decrypt.c}` と `crypto_xof/shake256/unrollround/shake256.c` で、秘密を含む作業領域を Monocypher で消去します。デカプセル化の implicit rejection を維持します。
- `crypto_kem/348864/vec/{controlbits.c,pk_gen.c}` の配列境界を C のコンパイル時定数にしました。再帰中の置換配列には専用の領域を使い、異なる整数型による作業領域へのアクセスを解消しました。`sk_gen.c` からは未使用の librandombytes ヘッダーも除きました。
- `cryptoint/` の 8、16、32、64 ビットの符号付き・符号なしヘッダーと対応する `*_optblocker.c` のバリア用オブジェクトを `const volatile` にしています。volatile 読み出しを保持し、状態は更新しません。
- 変更が必要な 348864 の upstream シンボリックリンクは通常ファイルに置き換えました。上記パッチにファイル種別の変更も含まれます。

## 更新手順

1. Monocypher は正式なタグをチェックアウトしてサブモジュール参照を更新します。SDK と libmceliece は公式の URL から取得し、SHA-256 を計算して記録します。
2. SDK と libmceliece を別ディレクトリに展開します。libmceliece のシンボリックリンクを保持できる環境で作業し、以下のコマンドをリポジトリルートで実行してパッチを適用します。LZMA SDK の CRLF を保持します。

   ```sh
   git apply --binary --directory=third_party/lzma2606 patches/lzma/0001-scalar-memory-only-build.patch
   git apply --binary --directory=third_party/libmceliece-20260622 patches/libmceliece/0001-embed-348864.patch
   ```

3. 新しいバージョンの API、ライセンスとビルド条件を確認し、バージョン付きのディレクトリ名と対応する CMake のパスを更新します。パッチを更新した場合は、同じ公式配布物に再適用して差分が再現できることを確認します。
4. CTest を実行し、公式の暗号既知解、v1 互換データ、単一アーカイブによるリンクを確認します。
