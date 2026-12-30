# iya-pep

The [iya-sts](https://github.com/rcbj/iya-sts) remote Policy Enforcement Point, embedded in a Rust application.

It is the shared PEP for the Rust authentication libraries: [`oidc-caep-risc`](https://github.com/rcbj/oidc-caep-risc-rust), [`saml2-sp`](https://github.com/rcbj/saml2-sp-rust), [`wsfed-caep`](https://github.com/rcbj/wsfed-caep-rust) and [`gnap-caep-risc`](https://github.com/rcbj/gnap-caep-risc-rust). Each library depends on it and enables it from its own configuration, so an application doesn't normally use this crate directly. The design is in [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

## Modes

- **`central`:** every decision is an AuthZEN evaluation (`POST /access/v1/evaluation`) at iya-sts. An optional Permit cache (`permitCacheMs`, at most 60 s) is off by default.
- **`local`** (the `local` feature): a lightweight XACML 3.0 engine decides in process. It holds only the bound application's policies (`GET /xacml/pep/policies?scope=bound-application`) and the realm's AuthZEN catalogue. It refreshes them when a `pep-policies-changed` Shared Signals event arrives, at `fallbackPollMs` (5 minutes) otherwise, or at `pollIntervalMs` (15 s) when the host has no signal stream.

### Policy revisions (`local`)

The service numbers every change to a realm's policies with a **revision**, one higher than any before it (iya-sts#2352), and `GET /xacml/pep/policies` carries it: a top-level `revision`, a `revision` on each policy row, and a `Policy-Revision` header on the `200` and the `304`. Two pulls answered by two nodes a moment apart can arrive in either order, and the revision is how the PEP tells the newer answer from the older one.

- **An older set is not installed from one answer.** A set whose `revision` is lower than the one held is discarded and the held set kept. That is expected, not an error, and is counted in `status().pulls_refused`. Only a strictly lower revision is refused: a set at the revision held under a new token is installed and its token adopted, because the service changes the token without raising the revision for a change that decides nothing (a description, an orphan mark). Two answers at the same revision under different tokens can't be told apart by when the service issued them, so the one installed later is kept; if that is the older token, the next pull sends it as `If-None-Match` and the service answers the current set.
- **A document never goes backwards from one answer.** The PEP keeps each held policy's revision, and refuses a set that sends one of them at an older revision, whether or not the set has a top-level revision; that refusal is reported on `status().last_error` until a set is installed.
- **A `304` raises the revision held** at once when its `Policy-Revision` is higher (a change outside the application's policies). A lower one does not lower it from one answer.
- **A service whose revision went back is followed.** Two real events lower the revision: the service's store is restored from a backup (the counter goes back with the policies), or a service on a memory store restarts and numbers from 1 again. A node a moment behind answers a lower revision once; a service that went back answers it every time. So after `local::LOWERED_AGREEMENT` (3) consecutive answers that agree on the same lower revision and the same token, the PEP adopts it: it installs that set, whose revisions replace those held, or, for `304`s, holds its set at the lower revision and forgets the documents numbered above it. Any answer that doesn't agree, or an install, starts the count again, so a single stale answer between current ones is always refused. The counting is made under the pull gate, in the same step as the revision check and the install. A restored service therefore costs three polls (or three `pep-policies-changed` events or `pull_now` calls). **The first pull is a full pull** (it sends no token) and installs whatever the service answers, at its revision; the crate has no other way to force one, and restarting the host is the other escape.
- **Logging.** The crate logs through the [`log`](https://crates.io/crates/log) facade, so a host that set a logger hears it: a run of refused lower answers is logged once at warn when it begins (not on every poll), and the adoption of a lower revision once at warn.
- **`503 temporarily_unavailable` keeps the held set.** The service is still numbering a change; the PEP pulls again after `Retry-After` or at its next scheduled pull, whichever is sooner (never sooner than a second). It is counted in `status().pulls_deferred`, not as a failure.
- **The heartbeat reports `policyRevision`**: the revision held, or `null` while none is. The service then counts the PEP current only while it holds the current token and the current revision.
- **`status().policy_revision`** is the revision held, read-only, beside `status().sync_token`. `None` while nothing is held, and from a service that sends no revisions.
- **A service from before revisions** sends none, and the PEP follows its sync token alone, exactly as before. A set without a revision is installed by its token and clears the revision held.
- **`central` mode** pulls no policies, so none of this applies to it, and its heartbeat sends no `policyRevision`.

Both modes take the same AuthZEN-shaped request and give the same answer. `local` maps an evaluation through the catalogue exactly as the service does, and its engine is held to the service's conformance corpus.

## Use

```rust
use iya_pep::{Access, Decision, Mode, Pep, PepConfig, Subject};

let config = PepConfig::new("pep-orders", Mode::Local, "/etc/app/pep-key.pem",
    "https://sts.example/realm/shop", "orders");
let pep = Pep::new(config)?;
pep.start()?;

let subject = Subject::user("alice", claims);
match pep.decide(&subject, &Access::new("read", "order", "42")) {
    Decision::Permit { obligations, .. } => { /* discharge the obligations, then serve */ }
    Decision::Deny { why } => { /* 403 */ }
    Decision::Unavailable { why } => { /* 403: fail closed */ }
}
// Or let the PEP choose the status: 200 for a Permit, 403 for anything else.
let status = pep.decide(&subject, &access).http_status();

// From the host library's verified SET stream:
pep.on_policy_event(&event_payload);
```

- **The subject** is a claims map the host library builds from its own sign-in. Only the claims the realm's catalogue declares are sent, because the service refuses an evaluation that names any other.
- **`decide` never fails, and every failure is a 403.** No policy held yet, a service that can't be reached or answers badly, an engine fault, or a panic while deciding is `Unavailable`, never a Permit; `Decision::http_status()` is 403 for it as for a Deny (200 only for a Permit).
- **A cached Permit does not outlive an outage.** In `central` mode with `permitCacheMs`, a failed evaluation or a failed heartbeat drops every cached Permit, and none is served until the service answers an evaluation again.
- **Obligations:** a Permit carries only obligations of the types named in `supportedObligations`. Anything else turns the Permit into a Deny.

## Threads

**One `Pep` serves every request thread.** It is `Send` and `Sync`; share it with an `Arc<Pep>` (or a `static`), and build it once, before the server starts listening. Every method takes `&self`.

- **`decide`** may be called from any number of threads at once. Each answer is for the subject and access it was asked about: the Permit cache is keyed by the whole request, subject included. In `central` mode it is a blocking network call; on an async runtime use `decide_async` (the `tokio` feature) or `spawn_blocking`.
- **A policy change wins over an answer in flight.** A Permit the service answered while `on_policy_event` (or a failed call) was clearing the cache is returned to its caller but not cached, so no later decide is served a Permit from before the change.
- **The Permit cache is a bounded LRU** of `permitCacheMaxEntries` entries (10,000 by default). A hit makes an entry the most recently used, and an insert over the bound evicts the least recently used; both are O(1). An expired entry is dropped when it is read, and the background worker sweeps out the rest once per `permitCacheMs`.
- **Pulls never overlap.** The background pull, an event's pull and `pull_now` take turns, and each one's revision check and install are one step under the same lock, so of two pulls finishing in either order the PEP ends on the newer revision.
- **`start` and `stop`** may be called from several threads; they take turns, and `status()` is never blocked by a `start` that is waiting for the service.
- **`reload_key`** may run while tokens are being granted: a token granted to the old key while the key changed is not kept, and is asked for again with the new one.
- **`on_policy_event`, `set_event_stream` and `status`** are cheap and may be called from any thread, including the host's signal-stream thread.

`tests/concurrency.rs` holds all of this, with threads started together on a barrier and the races repeated over rounds.

## The PEP's credential

The PEP has a key of its own: EC P-256, or RSA of 2048 bits or more. With it, the PEP:
- signs an RFC 7523 self-assertion through the `sts-remote-pep` client;
- gets a DPoP-bound token for each audience: `xacml:pep`, `xacml:pep-audit` and `authzen:evaluate`.

The key is certified, and the PEP bound to its application, with iya-sts's `issue-pep-credential`. `key_thumbprint()` lets the host library refuse a configuration where the PEP's key is one of its own. `reload_key()` reads a rotated key at once; otherwise the file is checked every 30 s.

### Signatures it makes and verifies

The PEP signs its self-assertion and its DPoP proofs with ES256 or RS256, by the kind of key. It has no post-quantum algorithm: an ML-DSA or composite key is refused as a configuration error.

It verifies no signature itself. The service answers it over TLS, whose server certificate is checked, and it treats its access token as opaque. The host library verifies the signal stream before it calls the PEP. So the realm may sign its tokens in any algorithm, post-quantum ones included, without a change here.

## Configuration

`PepConfig::from_json` reads a library's `pep` section:

| Member | Default | |
|---|---|---|
| `name` | (required) | The PEP's service account. |
| `mode` | `local` | `local` (pull the bound application's policies and decide in process; needs the `local` feature) or `central` (ask the service for every decision). A build without the `local` feature that leaves `mode` out is refused with a message saying so. |
| `assertionKey` | (required) | The path of the PEP's private key, in PEM. |
| `clientId` | `sts-remote-pep` | |
| `pdpUrl` | the library's issuer | The service, with `/realm/<id>`. |
| `application` | the library's client | The application the PEP is bound to. |
| `pollIntervalMs` | 15000 | `local` without a signal stream. |
| `fallbackPollMs` | 300000 | `local` with one. |
| `heartbeatIntervalMs` | 30000 | |
| `decisionRecords` | true | `local`: each decision is sent to the service's audit log. |
| `permitCacheMs` | 0 | `central` only; at most 60000. |
| `permitCacheMaxEntries` | 10000 | `central`: the most Permits the cache holds, from 1 to 1000000. Past it the least recently used is evicted. |
| `signals` | false | The host hands over `pep-policies-changed` events. |
| `supportedObligations` | [] | Obligation types the application discharges. |
| `tlsCa` | | PEM trust anchors for the service. |
| `timeoutMs` | 10000 | |

## Features

- **`local`:** the engine and the policy pull. Without it, only `central` is compiled.
- **`tokio`:** `start_async`, `decide_async` and `stop_async`. These are `spawn_blocking` around the same calls, as in `oidc-caep-risc`.
- **TLS, one of:**
  - **`rustls-native-roots`** (the default): rustls on the aws-lc-rs provider, offering the hybrid post-quantum group X25519MLKEM768 first, then X25519, P-256 and P-384, and trusting the operating system's store. No OpenSSL, native-tls or ring. Building aws-lc-rs needs a C compiler, and cmake on some platforms.
  - **`rustls`**: the same, trusting webpki's roots (Mozilla's) instead, for a host with no trust store. Only the roots webpki-roots trusts without name constraints are kept, because ureq 3 cannot carry the constraints. With `rustls-native-roots` as well, both sets are trusted.
  - **`native-tls`** (OpenSSL on Linux), opt-in with `default-features = false`. With a rustls feature on too, rustls is used.

  `tlsCa` is added to the roots in every case.

## Tests

```sh
docker build --target test .
```

- **The engine:** it must match the reference engine on every case of the pinned corpus (`tests/corpus/`, iya-sts's `xacml/pep-corpus` version 1).
- **The AuthZEN mapping:** held to the table the service and the container PEP are held to (`tests/authzen/`).
- **Both modes and the control plane:** run against a stub PDP (`tests/central.rs`, `tests/local.rs`).
- **Policy revisions:** `tests/revisions.rs`, against the same stub.
- **Concurrency:** `tests/concurrency.rs` (and the `concurrency_` unit tests): parallel decides for different subjects, a policy event during decides, a key reload during a token grant, concurrent pulls (and pulls answered revisions N and N-1 in either order), and `start`/`stop` from many threads. The stub serves several requests at once.

## License

MIT, in `LICENSE`. `tests/corpus/oasis/` is Apache-2.0 (`LICENSES/Apache-2.0.txt`). `tests/corpus/PROVENANCE.md` says why.
