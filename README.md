# Nostr Game Relay

A draft protocol and relay integration for turn-based games. [Nostr RS Relay 0.10.0](https://github.com/scsibug/nostr-rs-relay/tree/b5c1f642e4f4c3b9c54f5d18d66f4c53642076b4) runs unmodified. Its local gRPC admission hook delegates game decisions to an authority. A client waits for an independently signed receipt before advancing play.

The [transport build](.github/workflows/relay.yml) builds the pinned upstream Rust release on x86_64 and ARM64. It exports a Linux base with Node 24 and [official](relay/official.toml) and [peer](relay/peer.toml) configurations. Add a game authority and a protected writable state directory before using it. Bind the hook on loopback inside the same network namespace and start it before the official relay. Never expose the hook.

A stock relay may store events when its hook is unavailable. A WebSocket OK alone cannot settle a turn. The transport alone has no signing key, game engine or private state.

Upstream Rust code is [MIT licensed](https://github.com/scsibug/nostr-rs-relay/blob/b5c1f642e4f4c3b9c54f5d18d66f4c53642076b4/LICENSE). The event numbers here are experimental. This project is independent of the Nostr NIPs repository.
