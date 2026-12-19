# Nostr Game Relay

A draft protocol and relay integration for turn-based games. [Nostr RS Relay 0.10.0](https://github.com/scsibug/nostr-rs-relay/tree/b5c1f642e4f4c3b9c54f5d18d66f4c53642076b4) runs unmodified. Its local gRPC admission hook delegates game decisions to an authority. A client waits for an independently signed receipt before advancing play.

The [transport build](.github/workflows/relay.yml) builds the pinned upstream Rust release on x86_64 and ARM64. It exports a Linux base with Node 24 and [official](relay/official.toml) and [peer](relay/peer.toml) configurations. Add a game authority and a protected writable state directory before using it. Bind the hook on loopback inside the same network namespace and start it before the official relay. Never expose the hook.

## Implement the draft

Start with the [1d specification](SPEC.md), [draw vector](test/vector.json) and [signed exchange](test/roundtrip.test.js). These three entry points cover the wire contract, reproducible randomness and a game from Join through the final audit.

| Component | Role |
|---|---|
| [Lobby](src/lobby.js) and [dealer events](src/dealer.js) | Create and validate signed envelopes and session bindings |
| [Authority](src/authority.js) | Serialize moves with SQLite and restore the signed history on restart |
| [Rules adapter](src/dealer-engine.js) | Apply a decision and resolve automatic draws and dice before replying |
| [Receipt machine and reader](src/machine.js) | Verify a contiguous sequence, deliver seat views and replay after reveal |
| [Admission hook](src/admission.js) | Handle the Rust relay's EventAdmit RPC and send committed receipts back over loopback |

## Test on Linux

Use Node 24 and Docker. The first command below installs locked dependencies. The standalone test runs in memory. Supplying NRR_BIN also runs the wire exchange through Rust, including a rejected unauthorized receipt. Use a disposable host with port 18867 free.

```sh
npm ci --ignore-scripts
npm test
docker build -t game-relay .
container=$(docker create game-relay)
docker cp "$container:/app/nostr-rs-relay" /tmp/nostr-rs-relay
docker rm "$container"
NRR_BIN=/tmp/nostr-rs-relay npm test
```

## Run an isolated example

Use a clean state directory, two terminals on the same trusted host and a private test network. The example integration accepts a local module chosen by the operator. Replace the example URL with the exact WSS address clients will pin. Configure TLS at the network boundary. The supplied TOML files listen on all interfaces inside a container. The example below changes them to loopback for a host test.

```sh
# Terminal one
export GAME_DATA="$PWD/state/authority" GAME_MODULE="$PWD/test/fixture.js"
export RELAY_URL=wss://authority.example
npm start
```

```sh
# Terminal two
mkdir -p state/official state/peer
for role in official peer; do
  sed 's/0\.0\.0\.0/127.0.0.1/' "relay/$role.toml" > "state/$role.toml"
done
/tmp/nostr-rs-relay --config state/peer.toml --db state/peer &
peer=$!
trap 'kill "$peer"' EXIT
/tmp/nostr-rs-relay --config state/official.toml --db state/official
```

Clients pin the printed public key and both relay URLs. Use one writer per authority. Back up the stopped authority volume together with the relay databases. Never copy private keys into clients. Do not run the test fixture as a public service. The example lacks operator authentication, quotas and abuse controls. The dealer can see hidden information, and completed histories reveal all private moves. See [trust and recovery](SPEC.md#5-reconnection-and-finality).

A stock relay may store events when its hook is unavailable. A WebSocket OK alone cannot settle a turn. The transport alone has no signing key, game engine or private state.

Code and specification are [MIT licensed](LICENSE). Upstream Rust code retains its [original MIT license](https://github.com/scsibug/nostr-rs-relay/blob/b5c1f642e4f4c3b9c54f5d18d66f4c53642076b4/LICENSE). The event numbers here are experimental. This project is independent of the Nostr NIPs repository.
