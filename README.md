# SaveData

メモリ上のバイト列を暗号化し、復号時に改ざんを検知する C++20 ライブラリです。依存ライブラリは Monocypher のみです。

## API

```cpp
#include <savedata/savedata.hpp>

savedata::Bytes roundtrip(savedata::ByteView data, savedata::ByteView key,
                          savedata::ByteView seed) {
    const auto encrypted = savedata::encrypt(data, key, seed);
    return savedata::decrypt(encrypted, key);
}
```

鍵は32バイト、シードは24バイトです。空の平文も暗号化できます。呼び出し元はこのライブラリ専用の鍵を用意し、同じ鍵で暗号化するたびに CSPRNG で新しいシードを生成します。鍵とシードの生成、鍵管理、ファイル入出力は呼び出し元が担当します。

| 失敗条件 | 例外 |
|---|---|
| 鍵またはシードのサイズが不正、あるいは復号入力が40バイト未満 | `std::invalid_argument` |
| 出力サイズがバッファの表現可能範囲を超える | `std::length_error` |
| MAC の認証に失敗 | `std::runtime_error` |
| メモリ確保に失敗 | `std::bad_alloc` |

## バイナリ形式

| オフセット | バイト数 | 内容 |
|---:|---:|---|
| 0 | 24 | 加工済みシード `S` |
| 24 | 16 | MAC |
| 40 | 平文と同じ長さ | 暗号文 |

固定オーバーヘッドは40バイトです。`S` は鍵付き BLAKE2b-192 でシードから生成します。鍵付き BLAKE2b-256 で `S` から初期値 `H` を求め、最終バイトの下位4ビットが `0xA` になるまで BLAKE2b-256 を最大1,024回適用します。その時点の `H` を鍵付き BLAKE2b-256 に入力して暗号鍵を導出します。各ハッシュには所定の出力長を直接指定します。

暗号化には XChaCha20-Poly1305 を使用し、`S` を Nonce として渡し、AAD は空にします。復号時は格納済みの `S` から暗号鍵を再導出し、MAC の認証に成功したときだけ平文を返します。導出した鍵とハッシュの中間値は `crypto_wipe()` で消去します。

## ビルドとテスト

CMake 3.20 以上と C++20 対応コンパイラが必要です。初回のチェックアウトで Monocypher のサブモジュールを取得します。

```sh
git submodule update --init
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DSAVEDATA_BUILD_TESTS=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

親の CMake プロジェクトでは `add_subdirectory` で追加し、`target_link_libraries` で `savedata` をリンクします。静的ライブラリに Monocypher のコアが含まれます。テストのビルドは既定で無効です。

Monocypher はサブモジュールで 4.0.3 に固定しています。ライセンスは CC0-1.0 または BSD-2-Clause です。[Monocypher のライセンス](third_party/monocypher/LICENCE.md)
