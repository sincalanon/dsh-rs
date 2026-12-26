# dsh_bridge

Flutter-facing bridge over `dsh_client` and `dsh_remote`.

## Status

The Rust core (`dsh_core`, `dsh_client`, `dsh_remote`) is complete and
tested (140+ tests). This crate exposes the entry points
(`connect_local`, `list_sessions`, `prompt`, `open_remote_account`,
`list_hosts`, `connect_remote`) as plain async Rust functions over JSON
values.

## Next steps

1. Run `flutter_rust_bridge` codegen against `src/lib.rs` to generate the
   Dart bindings (the function signatures already match the Dart
   `DshClient` / `RemoteAccount` surface).
2. Build the `cdylib` for Android (`aarch64-linux-android`) / iOS
   (`aarch64-apple-ios`) and drop it into the Flutter app's `assets`.
3. Replace the Dart `DshClient` / `RemoteAccount` implementations with
   calls into the generated bindings; keep the Flutter UI unchanged.

## Build

```sh
cargo build -p dsh_bridge
```
