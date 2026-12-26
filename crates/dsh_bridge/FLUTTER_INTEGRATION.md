# Flutter integration

The Rust core (`dsh_core`, `dsh_client`, `dsh_remote`) is complete and
tested. This document is the remaining integration checklist; the codegen
itself needs a Flutter SDK + `flutter_rust_bridge_codegen`, which are not
available in this environment.

## 1. Add the dependency

In `app/pubspec.yaml`:

```yaml
dependencies:
  flutter_rust_bridge: ^2.0.0
```

## 2. Generate the Dart bindings

```sh
flutter_rust_bridge_codegen generate \
  --config-file crates/dsh_bridge/flutter_rust_bridge.yaml
```

This generates `app/lib/bridge/` from `crates/dsh_bridge/src/lib.rs`
(every `#[frb]` function).

## 3. Build the native library

```sh
# Android (per ABI)
cargo build -p dsh_bridge --release --target aarch64-linux-android
cargo build -p dsh_bridge --release --target armv7-linux-androideabi
# iOS
cargo build -p dsh_bridge --release --target aarch64-apple-ios
```

Drop the `.so`/`.dylib` into `app/android/app/src/main/jniLibs/<abi>/` and
`app/ios/Runner/` respectively.

## 4. Replace the Dart client calls

- `DshClient` construction → `connect_local(origin, token)` /
  `connect_remote(account, host, timeout)`.
- `listSessions` / `prompt` → the generated `list_sessions` / `prompt`
  bindings.
- `RemoteAccount` → `open_remote_account(...)` + `list_hosts`.

The Flutter UI stays unchanged; only the data layer swaps from
`packages/dsh_client` to the generated bindings.

## 5. Verify

```sh
(cd app && flutter analyze && flutter test)
```
