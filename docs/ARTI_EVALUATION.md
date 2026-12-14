# Should Aether embed arti instead of using an external Tor daemon?

Short answer: not yet. Keep the external SOCKS5 proxy as the supported path. Treat arti
as an optional, feature-gated second backend that we evaluate once its onion-service
support is no longer marked experimental. Details and the reasons follow.

## What Aether does today

- `aether_transport::proxy::connect` speaks plain SOCKS5 (CONNECT, domain-name address
  type, no authentication) to a numeric `--tor-proxy IP:PORT`. All outbound TCP goes
  through it, with no direct fallback.
- Aether does not bundle, start or configure Tor. You run `tor` (or anything that speaks
  SOCKS5) yourself.
- Inbound: you add a `HiddenServiceDir` / `HiddenServicePort` stanza to `torrc` that
  forwards to Aether's loopback listener. You read `hostname` and give it to contacts, or
  put it in a card with `card --onion`.
- Tested against a real Tor 0.4.9.11 daemon: `scripts/vm/tor-onion-real-test.sh` (18/18).
  Aether has never been run against arti.

## Facts about arti that must be re-checked

I cannot browse in this task, so everything below comes from memory of the project up to
my knowledge cutoff. Each item marked **[re-check]** must be confirmed against the current
arti release notes, the `arti-client` docs and the Arti issue tracker before anyone acts
on it.

- Arti is the Tor Project's Rust implementation of Tor. The client reached 1.0 in 2022.
  Using it as a SOCKS proxy (`arti proxy`) or as a library (`arti-client`) works for
  ordinary outbound streams. **[re-check]** current version and MSRV.
- Onion-service **client** (connecting to `.onion`): added behind a cargo feature
  (`onion-service-client`) and, as I recall, marked experimental for some time.
  **[re-check]** whether it is now on by default, whether it supports v3 only (v2 is gone
  from Tor), and whether client authorization for restricted discovery works.
- Onion-service **hosting**: added behind a separate feature (`onion-service-service`),
  experimental in the releases I know. Gaps I recall from release notes include missing
  or partial DoS defences (proof-of-work, rate limits), missing or partial vanguards,
  and key-management limits. **[re-check]** every one of these. This is the item that
  matters most for Aether, because hosting is how a peer receives messages.
- Stream isolation: arti's API has isolation groups per `TorClient` clone, so Aether
  could give each persona or each contact its own circuits. **[re-check]** the exact API.
- Pluggable transports (bridges, obfs4, snowflake): partial in arti when I last looked.
  **[re-check]**. External `tor` supports them today.
- Mobile: the Tor Project and others have shipped arti in mobile experiments.
  **[re-check]** whether any iOS or Android app ships it in production, and what the
  background-execution story is.
- Binary size: an arti build is a few to a few tens of MB depending on features and
  target. I have no number for Aether's feature set. **[re-check]** by measuring.

## Comparison

| Topic | External `tor` + SOCKS5 (now) | Embedded arti |
|-------|-------------------------------|---------------|
| Maturity | Over 20 years of deployment and review | Younger. Onion service hosting was experimental as far as I know **[re-check]** |
| Onion client | Full | Feature-gated, status **[re-check]** |
| Onion hosting | Full (`torrc`) | Feature-gated, status **[re-check]** |
| User setup | User installs and configures Tor, edits `torrc`, copies the onion name by hand | Aether can create the onion service itself and print the name. This is a real UX gain |
| Per-persona onion | One `HiddenServiceDir` per persona, by hand | Could be created and removed with the persona |
| Stream isolation | Aether sends no SOCKS auth, so streams share circuits by default rules. Isolation needs a separate SOCKS port or auth per persona | Library API for isolation **[re-check]** |
| Memory safety | C code in the Tor daemon | Rust. Removes one class of bug in the Tor client. Aether already pulls in C code (SQLCipher, vendored OpenSSL) |
| Binary size | Aether unchanged. Tor is a separate package | Larger Aether binary and longer builds. Measure before deciding |
| Attack surface in the Aether process | Small SOCKS client. Tor bugs stay in another process | The whole Tor client and a large dependency tree run in the same process as the identity keys and the database key |
| Process separation | Tor runs as its own user or process, so a Tor bug does not hand over Aether's keys | None. A memory or logic bug in the embedded stack sits next to the vault key. Rust lowers the risk but does not remove it |
| On-disk traces | Tor state is in Tor's data directory, outside the Aether profile | arti state (guards, consensus cache, onion keys) lives wherever Aether puts it. It shows that Tor is used, and it must go through `wipe` and be encrypted or the examiner reads it. See `docs/HIDDEN_PROFILE.md` |
| Updates | The OS package manager updates Tor | Aether must ship a new build for every arti security fix |
| Mobile | Hard. Another app must run Tor, or you bundle the daemon, and background rules kill it | Easier to link into one app. Still bound by iOS and Android background limits **[re-check]** |
| Testing | Real test exists | Would need a new real-network test and a new CI job |
| Fingerprinting | Tor's own client behaviour | Arti's circuit-building and timing may differ from `tor`. **[re-check]** whether arti users stand out |

## Attack surface, in more detail

Embedding puts a network-facing, parser-heavy stack in the same address space as the
long-term identity key, the Olm ratchet state and the SQLCipher key. Today a Tor bug
would not directly reach those. With arti it would. Rust makes memory bugs less likely,
and arti is a serious project, but it is large and young. The mitigation is to run arti
in a separate helper process that Aether talks to over a local socket, which gives most
of the process-separation benefit and loses most of the size and UX benefit.

Supply chain also grows. arti brings in many crates. Aether would need `cargo deny` or
`cargo vet`, and a policy for upgrades.

## Mobile

Aether has no Android or iOS app yet (README section 10, "Planned"). When it does:

- Bundling the C `tor` daemon on iOS is awkward. The platform restricts background
  processes and spawning.
- Linking arti as a library avoids a separate process, which is the main reason people
  want it on mobile.
- Both still depend on the OS keeping the app alive to receive on an onion service.
  A hidden service that is offline cannot receive. Aether's outbox hides this for the
  sender but a recipient who is rarely online will see long delays.

Decide this when a mobile client exists, with a measured size and battery cost.

## Recommendation

1. Keep the SOCKS5 path as the only supported Tor path for now. It is tested against a
   real daemon, and the code is small.
2. Do not embed arti in the default build. Hosting support is the blocker, and the
   process-separation loss is a real cost for a messenger.
3. Cheap steps that keep the option open:
   - Run the existing Aether SOCKS client against `arti proxy` (arti's SOCKS mode) as an
     experiment. It needs no code change for outbound traffic. Record the result.
   - Put the Tor dial behind a small trait in `aether-transport` so a second backend
     can be added without touching callers. Do not do this until a second backend is
     actually being built.
   - Add per-persona SOCKS isolation (separate SOCKS auth string per persona) to the
     external path. This fixes a known gap without arti.
4. Re-evaluate when all of these hold, each confirmed from current arti release notes:
   onion hosting is not marked experimental, DoS defences and vanguards are in, a
   separate-process mode or a measured acceptable in-process risk exists, and a real-Tor
   test like `scripts/vm/tor-onion-real-test.sh` passes against arti.
5. If a mobile client is built first, evaluate arti then, because the daemon route may
   not be workable there.

## What would change this

- A serious bug or end-of-life in the C Tor client path. Unlikely.
- Arti hosting reaching parity with `tor`, with a Tor Project statement to that effect.
- A user-research finding that the `torrc` setup stops most people from using Tor at all.
  That is a real cost: if users do not set it up, they send nothing over Tor.
