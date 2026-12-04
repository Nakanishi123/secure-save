# SaveData

メモリ上のバイト列を LZMA で圧縮し、Classic McEliece-348864、HKDF-SHA512、XChaCha20-Poly1305 を使って暗号化する C++20 ライブラリです。呼び出し元が CSPRNG、鍵の保管、ファイルの読み書きを担当します。

## ビルド

CMake 3.20 以上、C11 と C++20 に対応したコンパイラが必要です。初回のチェックアウトでは Monocypher を取得します。ソースが揃った後、以下の CMake コマンドはオフラインで実行できます。

```sh
git submodule update --init --recursive
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DSAVEDATA_BUILD_TESTS=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

生成物は Linux・macOS で `libsavedata.a`、Windows の MSVC で `savedata.lib` です。依存する C ソースも同じアーカイブに含まれます。親の CMake プロジェクトからは次のように利用できます。テストのビルドは既定で無効です。

```cmake
add_subdirectory(path/to/SaveData)
target_link_libraries(Game PRIVATE savedata)
```

## API

公開ヘッダーは `<savedata/savedata.hpp>` です。アプリケーション初回起動などで鍵ペアを生成し、以後のセーブでは保存した鍵を使います。

```cpp
#include <savedata/savedata.hpp>

// app_cs_random はアプリケーションが用意した CSPRNG コールバック。
// この鍵ペアを生成するのは初回のみ。
const auto keys = savedata::generate_keypair({app_cs_random, app_rng_context});

const savedata::Bytes original{0x01, 0x02, 0x03, 0x04};
const auto encoded = savedata::encode(original, keys.public_key,
                                      {app_cs_random, app_rng_context});
const auto decoded = savedata::decode(encoded, keys.secret_key);
```

- コールバックは要求されたバッファを完全に埋めて `true` を返します。失敗を示す `false` とコールバック内の例外は、公開 API で `std::runtime_error` になります。呼び出しが並行する場合、アプリケーション側で独立した RNG コンテキストを用意できます。
- 公開鍵は 261,120 バイト、秘密鍵は 6,492 バイトです。戻り値の秘密鍵と復号後の平文の保管・破棄は呼び出し元が担当します。
- 圧縮レベルは 0〜9、既定値は 5 です。空の入力を扱えます。エンコードの入力上限とデコードの既定展開上限は 64 MiB です。
- `DecodeOptions::max_output_size` は展開上限を指定します。認証前の大きな割り当てを制限するため、受理する圧縮ストリームの長さは `2 × min(max_output_size, 64 MiB) + 64 KiB` 以下です。LZMA 辞書の上限は 64 MiB です。展開時は出力領域を辞書に使い、SDK の追加割り当ては 1 MiB に制限します。圧縮時の SDK の割り当て上限は 768 MiB です。
- 引数や外部ヘッダーの不正は `std::invalid_argument`、サイズ制限違反は `std::length_error`、認証失敗や圧縮ストリームの異常は `std::runtime_error` で通知します。C++ のメモリ割り当て失敗も例外になります。

## v1 バイナリ形式

| オフセット | バイト数 | フィールド |
|---|---:|---|
| 0 | 4 | ASCII `SVDT` |
| 4 | 1 | バージョン `0x01` |
| 5 | 1 | アルゴリズムスイート `0x01` |
| 6 | 2 | 予約済み `0x0000` |
| 8 | 96 | Classic McEliece KEM 暗号文 |
| 104 | 24 | XChaCha20-Poly1305 nonce |
| 128 | 16 | Poly1305 認証タグ |
| 144 | 可変 | 暗号化済みペイロード |

先頭 128 バイトを AAD にします。HKDF-SHA512 は 32 バイトの KEM 共有秘密、空の salt、末尾の NUL を除いた ASCII の `SaveData/v1/348864/XChaCha20-Poly1305` を使い、32 バイトの鍵を導出します。

ペイロードは元データサイズの uint64 little-endian 表現、SDK の LZMA プロパティ 5 バイト、raw LZMA ストリームの順です。固定オーバーヘッドは 157 バイトです。エンコーダーは LZMA の終端マーカーを書き込みます。デコーダーは認証の後に展開し、宣言サイズと出力サイズの一致、および圧縮ストリームの完全消費を確認します。

## セキュリティの適用範囲

セーブデータの機密性、暗号文の整合性、偶発的な破損の検出を対象とします。公開鍵を持つ第三者も有効な新規セーブを作成できます。作成者の確認やロールバック防止には、アプリケーション側の仕組みが必要です。ゲームに同梱した秘密鍵は実行ファイルやプロセスの解析で抽出される可能性があります。

2026年12月5日時点で、Classic McEliece は NIST の第4ラウンドで標準化対象に選ばれませんでした。構造的暗号解析では識別手法と、仮定付きの鍵回復コストの引き下げが公表されています。348864 に対する試算の一つは約 2^126.77 ビット演算で、アドレス計算とメモリ転送のコストを除いたモデルです。後続の分析でも、フルサイズの鍵回復は実証されていないと整理されています。ドイツ BSI は2026年9月29日付の評価で新規開発での採用を推奨しない方針を示しました。v1 では指定の 348864 を使用しています。[NIST IR 8545](https://csrc.nist.gov/pubs/ir/8545/final)、[IACR ePrint 2026/1630](https://eprint.iacr.org/2026/1630)、[IACR ePrint 2026/1786](https://eprint.iacr.org/2026/1786)、[2026年10月の分析](https://arxiv.org/abs/2610.31196)、[CRYPTREC の BSI 評価の要約](https://www.cryptrec.go.jp/report/cryptrec-mt-1551-2026.pdf#page=6)

## テスト

CTest は最大サイズと空入力の往復、改変・切断・誤った鍵、展開上限と不正な LZMA メタデータ、乱数失敗と並行呼び出しを確認します。暗号の検証には libmceliece 公式の 348864 の既知解チェックサム、Monocypher 公式ベクトル、v1 固有の HKDF 期待値を使います。互換性テストは独立に組み立てた固定データを復号します。

Clang と libFuzzer でファザーをビルドできます。ファザーは通常の外部入力と、テスト用の鍵で認証した圧縮ペイロードの両方を公開デコード API に渡します。

```sh
cmake -S . -B build/fuzz -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_C_FLAGS="-fsanitize=fuzzer-no-link,address,undefined" \
  -DCMAKE_CXX_FLAGS="-fsanitize=fuzzer-no-link,address,undefined"
cmake --build build/fuzz
clang++ -std=c++20 -fsanitize=fuzzer,address,undefined -Iinclude -Isrc \
  tests/fuzz_decode.cpp build/fuzz/libsavedata.a -o build/fuzz_decode
build/fuzz_decode -runs=4000 -max_len=4096
```

依存ライブラリの配布元、ハッシュ、ライセンス、パッチと更新手順は [third_party/README.md](third_party/README.md) を参照してください。
