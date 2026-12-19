# Asynchronous Nostr games · trusted dealer profile 1d

**Status** Experimental interoperability draft, revision 1. The numeric kinds are provisional. This document has no assigned NIP number. The [MIT license](LICENSE) covers this specification and the reference implementation. An incompatible change needs a new profile identifier.

An authority combines a referee and a dealer. The referee accepts one legal successor to the current position. The dealer provides private draws without requiring a second player to be connected. Both roles use the authority identity pinned at table creation. Implementations MAY use a relay extension, a companion process or a separate service. The wire contract is the same.

## 1. Conventions

The words MUST, MUST NOT, SHOULD and MAY indicate requirements, prohibitions, recommendations and options. A participant implements [NIP-01 events and subscriptions](https://github.com/nostr-protocol/nips/blob/master/01.md) and [NIP-44 v2 encryption](https://github.com/nostr-protocol/nips/blob/master/44.md). Verify every event ID and signature, including nested events. Reject signed envelopes over 262144 UTF-8 bytes. Unknown versions MUST NOT silently enter a peer session.

* Event IDs, hashes, seeds and x-only public keys are 64 lowercase hexadecimal characters. Signatures are 128 lowercase hex characters. The field named `npub` in this profile contains the hex identity key. Integers in tags are canonical unsigned decimal strings. Seat indices start at zero. Relays use wss, with ws permitted on loopback for testing.
* `J(x)` is UTF-8 canonical JSON. Sort object keys recursively by UTF-16 code units, use ECMAScript JSON string and number encoding, no whitespace, and retain array order. Prohibit negative zero, nonfinite numbers, sparse arrays and non-JSON values. See [the encoder](src/canonical.js). Use this encoding for content except encrypted strings. For NIP-01 IDs retain the normal NIP-01 serialization. `H` is SHA-256. HMAC uses SHA-256 with a raw byte key. Use NIP-44 v2 throughout, with 1 to 65535 plaintext bytes.
* An authority MUST allowlist deterministic game modules by exact game and version. No peer-supplied executable code is trusted. Rules, legal actions, seat range, private projection, shuffle groups, compulsory operations, public events, victory and scoring MUST match across implementations. A transport can serve many different rules modules. [Fixture](test/fixture.js) defines a two-decision interoperability example.

## 2. Agreement and opening

These tags, in this order, form the agreement `A` appended to Table, Join and Root. Substitute the indicated values. Repeated tags below retain their array order.

```json
[["proto","1d"],["referee","<authority>","<official URL>","<seconds>","dealer-v1","pause"]]
```

Require one agreement, a duration of 86400, 259200 or 604800 seconds, and exactly two distinct ordered relay URLs including the official endpoint. The other is for peer traffic. Preserve this agreement across the entire game. No in-game downgrade or silent signer change is valid. Users MAY choose another protocol before creating a table.

| Step | Kind | Author | Purpose |
|---|---:|---|---|
| Table | 37450 | Host identity | Advertise the game, rules and agreement |
| Commitment | 7464 | Authority | Bind one hidden seed and public encryption key to the table |
| Join | 7451 | Player identity | Bind a unique session, commitment and player randomness |
| Root | 7450 | Host identity | Fix the seat order and the complete agreement |
| Receipt zero | 7466 | Authority | Publish the opening and deliver each hand |
| Intent | 7465 | Player session | Propose an encrypted action against exactly one predecessor |
| Receipt | 7466 | Authority | Settle the action and all resulting mandatory game operations |

### Table

Choose a fresh 1–64 character ID matching `[A-Za-z0-9._-]+`. Never reuse an address. The address is `37450:<host hex>:<id>`. Tags are given as arrays, followed by A.

```json
[["d","<id>"],["game","<game>"],["v","<version>"],["seats","<count>"],["deadline","<seconds>"],
 ["p","<invited identity>"],["open","<open seats>"],["relay","<official URL>"],["relay","<peer URL>"],["status","open"]]
```

Repeat p zero or more times, once per invite. The creator holds one seat. Invite count plus open count equals total minus one. Total seats must be between 2 and 64 and within the module's limits. Game and version are nonempty strings of at most 64 UTF-16 code units. Content is `J({rules})`. The host can close the table as cancelled before rooting or mark it started after rooting. Signed updates cannot change the rules, authority or relay list. A host that closes unused seats first updates the table counts. The reference [lobby codec](src/lobby.js) defines strict decoding and validation.

### Commitment

The authority MUST durably reserve 32 fresh random bytes S per address before taking joins. Compute `boxSecret = HMAC(S, UTF8("bg-dealer-v1/box"))`. Use its x-only public key as `box`. Resample S before committing if the secret is not a valid signing scalar. Sign 7464 with the authority key. Its tags are exactly

```json
[["a","<address>"],["rules","<H(J(rules))>"],["v","<game>","<version>"]]
```

Content is `J({box,hash:hex(H(S))})`. Check the signed author, tags, commitment ID and payload. Changing the commitment after joins invalidates the agreement.

### Join

Use a fresh identity-bound session keypair, a fresh deck keypair and 32 fresh random bytes R per seat. The deck proof is retained for compatibility with the lobby. Dealing itself needs no peer proof round. Join tags are

```text
[["a",address],["p",host],["rules-hash",hex(H(J(rules)))],["v",version],
 ...A,["deal",commitment.id,hex(R)]]
```

Content is `J({deckKey,pok,relays,session,sessionSig})`. The session signing key signs the 32-byte digest of the exact UTF-8 string `bored-games/v1/session\n<address>\n<identity hex>` using BIP-340. The two separators are LF bytes. The deck key is the 33-byte compressed secp256k1 point X, encoded with unpadded base64url. Encode proof scalars as 32-byte unsigned big-endian values in unpadded base64url. The proof object is `{c,s}`. Verify the existing Schnorr proof for X over the ordered context [address, identity hex, session hex] using [proof verification](src/pok.js) and [length-prefixed encoding](src/encoding.js). Reject invalid points, duplicate keys or missing session proofs. See [the executable Join example](test/roundtrip.test.js).

### Root

Only the host may sign the Root. Include one e tag per seat in seat order. The optional shuffle-order tag with value any is a legacy lobby hint. It does not change the dealer's ordering.

```text
[["a",address],["game",game],["v",version],["deadline",seconds],["rules-hash",hex(H(J(rules)))],
 ["e",joinId,relayHint,"seat:0"],...,["relay",official],["relay",peer],...A]
```

Content is `J({rules,seats:[{deckKey,npub,session},...]})`. The relay hint is a relay URL or an empty string. Enforce exact matches to each signed Join, identical commitment, rules, endpoints and authority. Check invitations, seat count, host membership, join uniqueness, all proofs and the module's rules. Reject a session equal to any player identity or its own deck key's x-coordinate, and an identity sum of deck keys. Each address can start once. The authority issues receipt zero without any player intent.

## 3. Official sequence

A valid player decision is either `{"action":<module action>}` or `{"resign":true}`. Sign the intent with the session key. Use exactly `[["e",rootId],["prev",priorReceiptId]]`. Encrypt `J([rootId,priorReceiptId,decision])` to box with a fresh random NIP-44 nonce. Check the inner binding as well as the tags. A signed intent alone does not advance a game.

The authority serializes acceptance per game. Validate the acting seat, legality against the complete state, signature, predecessor and deadline. Atomically persist the decision, receipt and recoverable state before returning acceptance. Retrying an accepted ID MUST return the original signed receipt. Reject a different candidate for that slot. Recover committed work after restart. Never wait for a write to the same relay inside its admission callback. Publish committed receipts through a durable outbox after returning.

Use exactly `[["e",rootId],["index",decimal(seq)],["prev",prev],["proto","1d"]]` for 7466. Its canonical content has these fields.

| Field | Rule |
|---|---|
| seq, prev | Start at 0 with prev equal to Root ID. Increment by one and name the previous signed receipt ID thereafter. |
| ms | Nondecreasing integer acceptance time in Unix milliseconds. Event created_at equals floor(ms / 1000). |
| intent | Complete signed 7465 event or null for opening and automatic timeout. |
| commit | Complete signed commitment on opening, null later. |
| changes | Public patch from previous public state, initially null. |
| secrets | One encrypted seat patch per seat in Root order. |
| events | Public, deterministic module log entries only. Default is an empty array. |
| outcome | Terminal module result including places and scores, otherwise null. |
| stop | Null or an object with reason resign or timeout and the affected seat. |
| reveal | Hex S exactly when outcome or stop is set, otherwise null. |

The first legal successor the authority commits wins. Player timestamps, network arrival at a different relay, relay storage and NIP-01 OK do not establish a move. At or after `previous.ms + 1000 * seconds` the authority MUST reject actions and issue a timeout for the pending seat even with no player connected. A seated player may resign before expiry. With no played actions, stopping cancels the game without scores. Otherwise apply [forfeit ranking](src/audit.js) and mark it unrated. A completed chain has no successor.

## 4. Draws and private state

Entropy E is the ordered array of Join randomness values as **hex strings**. For each stream label L set `K = HMAC(S, J(["bg-dealer-v1",E,L]))`. For counter zero onward take the first four bytes of `HMAC(K, UTF8(decimal(counter)))` as a big-endian unsigned word. To sample below n, discard words at or above `floor(2^32 / n) * n`, then take the remainder modulo n. Increment the counter on every attempt.

* For deck D use `deck/D`. Start from labels 0 through size minus one. Shuffle each consecutive partition in list order, or the whole deck if there are no partitions. Descending Fisher–Yates swaps i with a sample below i+1. Then shuffle each listed second-round group of positions in order, continuing the stream.
* For a reshuffle use `epoch/D/epochNumber` with the module's remaining plaintext order. For a dice request use `roll/seq/step/requestId`, with the zero-based compulsory step within that transition. Return one plus the bounded sample for each die. Resolve draws, mandatory contributions and reveals before waiting for voluntary input. See [automatic transitions](src/dealer-engine.js).
* A patch is an ordered array of `[path,value]` pairs. A path is an array of string keys or decimal array indices. Start with a deep copy. Replace the entire document for an empty path. Replace an existing value or append one array element at its length. Reject unsafe paths and prototype keys. For canonical replay, emit no patch for identical primitives. Recurse through arrays in increasing order if they have not shrunk. Recurse through objects with identical key sets in the module's output enumeration order. Otherwise replace the whole subtree. See [difference and replay](src/machine.js). A module must fix its property enumeration order across languages.
* First apply changes to the previous spectator view. Each private patch goes from the **new spectator view** to that seat's current view. Encrypt `P=J([rootId,prev,seq,seatIndex,patch])` under the box and session conversation key. The deterministic NIP-44 nonce is `H(J(["bg-dealer-v1/nonce",hex(S),UTF8decode(P)]))`. Verify all four bindings after decryption.

## 5. Reconnection and finality

Subscribe to 7466 by pinned author and #e Root ID. Validate before applying. Buffer out-of-order receipts, ignore identical duplicates, request absent predecessors by exact ID, and suspend when history is incomplete. A previously saved head is a checkpoint. Never sign against a regressed prefix. Persist the exact signed outbound intent until settled. Retry identical bytes after a disconnect. Two distinct authority signatures for one slot are dispute evidence. Freeze the result. Do not choose a winner by a relay's retrieval order.

On reveal, check the hash and box, rebuild the opening and replay every signed action with the committed randomness and module. Regenerate every public and encrypted projection, deadline decision, outcome and canonical receipt content. Require exact agreement before labeling the result audited. Retain the last receipt ID as the final checkpoint. No other player needs to be online.

The dealer sees every hand during play. Anyone who obtains a complete terminal history can recover earlier private actions and unseen cards. Replay cannot prove fair network timing, prevent selective withholding or detect information leaked by an operator. A malicious signer can equivocate between isolated participants until they compare evidence. A service outage suspends accepted play while deadlines continue to run. Never use two active writers for the same authority identity.

## 6. Implementer checks

Use [the deterministic draw vector](test/vector.json) and [the runnable exchange](test/roundtrip.test.js). Reproduce the word stream and deck order from fresh counters. Check rejection of wrong signers and a changed reveal, duplicate submissions after restart, out-of-order delivery and recovery without peers. Run with the Rust binary before claiming transport compatibility. Profile identifiers and provisional event kinds require community review before standardization.
