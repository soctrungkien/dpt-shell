# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [2.23.0] - 2026-12-19

Fork integration of upstream `luoyesiqiu/dpt-shell` main (25 commits, up to
`262dea5`), keeping the fork's encryption upgrade and adding compatibility
fixes for processes started through Shizuku, root or adb.

### Added

- `DptCipher`, a custom ARX-Feistel stream cipher used for every encrypted
  artifact instead of RC4:
  - the dex zip embedded in the shell dex,
  - the `.bitcode` section of the shell libraries,
  - the code-item metadata file,
  - the instruction bytes of every protected method (per-method 64-bit tweak
    derived from method index and instruction size).
- The code-item metadata file is encrypted as
  `[16-byte random nonce][DptCipher ciphertext]`, with a per-file subkey
  derived by `HMAC-SHA256(config key, nonce)`; the protobuf layout is no longer
  exposed in plaintext.
- Shell key masking before it is written into the native library, so the key
  cannot be read back directly with `readelf`/`strings`.

### Changed

- Merged upstream refactor: code-item metadata is now a protobuf
  `CodeItemStore` (`method_id -> code_off`) and protected methods are marked
  `native` with `code_off = 0`, then restored at runtime before the class is
  defined.
- Merged upstream key storage: the shell key lives in a dedicated ELF section
  (`.dpt.data`) whose section header is removed after the key is written.
- Version bumped to 2.23.0.

### Fixed

- Shizuku / root / adb (`app_process`) compatibility:
  - `getDataDir` is now null-safe (the reflection chain can return null in
    these processes) and falls back to `/data/user/0/<pkg>` or
    `/data/data/<pkg>`.
  - `getCompressedDexesPath` / `getCodeCachePath` return an empty path when the
    data directory cannot be resolved.
  - `combineDexElements` and `extractDexesInNeeded` skip gracefully instead of
    building `/code_cache/...` paths from an empty data directory.
  - Existing APK-selection fallbacks (`java.class.path`, `/proc/self/maps`)
    preserved, so the correct application APK is used when the process was
    started by Shizuku or a root/adb user service.

### Upstream commits merged

<details>
<summary>25 commits from luoyesiqiu/dpt-shell main</summary>

- Update version (`262dea5`)
- Remove HowItWorks.zh-CN.md (`a0b0c4c`)
- Merge pull request #221 from Qwanwin/fix/native-bounds (`e55a2cd`)
- Merge pull request #218 from Qwanwin/fix/sign-failure-empty-output (`977c249`)
- fix(builder): keep unsigned package when signed output is missing (`a6156a2`)
- style(native): reformat separate_dex_number and parseClassName (`cd04507`)
- Merge branch 'feat/code-item-protobuf' (`ddaf17b`)
- feat: use protobuf metadata and mark protected methods native (`352ce98`)
- fix(native): pass destination size at parseClassName call sites (`74bea59`)
- fix(native): bound maps parsing, dex number scan, class name copy (`3ecb45d`)
- fix(native): bound parseClassName destination (`9125358`)
- Merge pull request #219 from Qwanwin/fix/keep-classes-no-clinit-inject (`b3d9c72`)
- Merge pull request #220 from Qwanwin/fix/resolve-relative-manifest-names (`b94dc00`)
- fix(builder): resolve relative Application and AppComponentFactory names from the manifest (`97ea0b7`)
- fix(builder): do not inject JniBridge clinit into kept classes (`99e7aa6`)
- fix(builder): fail instead of reporting an empty package when signing (`f5d7adc`)
- Merge pull request #217 from dakun666/fix/defer-application-oncreate (`f5a7368`)
- 修复 Provider 安装期间提前调用 Application.onCreate 的问题 (`3009855`)
- Update version (`f6be3e4`)
- fix: remove the key section header after writing the key (`bdc7d3f`)
- feat: bump version to 2.22.0 (`77c3ad4`)
- feat: store the shell key in a dedicated section (`3a7e3b2`)
- fix: keep keep-classes working on dex files that contain Compose classes (`8c0621e`)
- fix: take the shell build key from the jar manifest only (`b87e0a2`)
- fix: keep JNI native method names out of plain global data (`f112268`)

</details>
