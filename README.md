# dsh-rs

Rust rewrite of the core of [dsh-Go](https://github.com/ccch1mneyyy/dsh-Go)
(the `packages/dsh_client` and `packages/dsh_remote` Dart packages), keeping
the Flutter UI and migrating the protocol client, remote transport and
domain APIs to Rust. The goal is functional parity with the Dart client;
the Rust core is the single source of truth for wire behavior.

## Layout

```
crates/
  dsh_core/     Protocol layer: Noise IK crypto, WebSocket + mux, RPC,
                connection, carriers, host events.
  dsh_client/   Domain layer: sessions, watch (gap repair), transcript
                reducer, providers, plugins + market index, goals,
                agent backends + channels + WSL, agent team, companion,
                device hub, workspaces, speech, todos, Hive gossip engine.
  dsh_remote/   Remote transport: relay, gateway, P2P/WebRTC upgrade,
                pairing, account, session transfer, encrypted backup store.
  dsh_bridge/   Flutter-facing entry points (flutter_rust_bridge codegen
                pending; see crates/dsh_bridge/README.md).
```

## Build and test

```sh
cargo test --offline          # 143 tests
cargo clippy --all-targets    # warnings only (dead fields, type complexity)
```

## Status

Core migration is complete and verified: protocol, transport, domain
APIs, the `_AgentFeeds` link mode, the encrypted backup store and the
`dsh_bridge` entry points all have Rust counterparts with tests
(143 passing). Releases are built by GitHub Actions (Windows +
Linux x86_64/aarch64) — see the [Releases](https://github.com/sincalanon/dsh-rs/releases)
page.

What remains is Flutter-side integration only (requires a Flutter SDK):

- Run `flutter_rust_bridge_codegen` with
  `crates/dsh_bridge/flutter_rust_bridge.yaml` to generate the Dart
  bindings, then cross-compile `dsh_bridge` for Android/iOS and swap
  the App's `packages/dsh_client` calls for the generated bindings
  (see `crates/dsh_bridge/FLUTTER_INTEGRATION.md`).
- Wire `CompanionPromptScope` / `CompanionPromptCommit` into the App's
  session/follow subscription (the ownership model is implemented and
  tested in `crates/dsh_client/src/companion.rs`).

The Rust core itself needs no further porting work.

## Advantages over the Dart original

| Aspect | Dart original | Rust rewrite |
|---|---|---|
| **Memory safety** | GC, mutable shared state, easy to alias | Ownership + lifetimes; no data races by construction |
| **Concurrency** | Single-threaded event loop; `Future` chains | `tokio` async tasks, explicit `Arc`/`Mutex` boundaries, per-link pumps |
| **Crypto** | `cryptography` package, async | `chacha20poly1305`/`aes-gcm`/`sha2`/`hmac`, synchronous, no hidden allocations |
| **Wire fidelity** | Hand-rolled JSON parsing with `asMapOrEmpty` | Same tolerant parsing, but typed `serde_json::Value` boundaries with explicit `Option` propagation |
| **Testing** | `dart test` against live Hosts mostly | 143 offline tests with in-memory mock carriers/transports, golden vectors (Noise IK, pairing proof) byte-for-byte |
| **Error handling** | `throw` / `DshRemoteException` with string codes | Typed `DshError` variants (`Http`/`Remote`/`Protocol`/`Transport`/`Closed`) |
| **Lock safety** | No locks (single-threaded) | Deadlock-prone `std::sync::Mutex` sites audited; temporary-guard lifetime traps fixed and covered by a two-node replication test |
| **Deployment** | Dart AOT + platform channels | One `cdylib` per target (Android/iOS), no Dart runtime in the core |

## License

AGPL-3.0 (upstream).
