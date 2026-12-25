# CiphraTun

[Русский](README.ru.md)

**A V2RayTun-class Android client where every byte of configuration is
sealed inside [Ciphra](https://github.com/monxley/Ciphra) — the
encrypted-by-default SQL database.**

Xray-family clients keep your most sensitive material — server addresses,
UUIDs, passwords, subscription URLs, connection history — in plaintext
SQLite or SharedPreferences. CiphraTun stores *all* of it in Ciphra:
row values, column names and even table names reach flash only as
ChaCha20-Poly1305 ciphertext, keyed from a hardware-bound master key.
Grep `/data/data/app.ciphratun` all you want; there is no plaintext in it.

> **Status: v0 scaffold + standalone hardening.** Storage, parsers,
> config generation, VPN service, PIN vault, morphing, and failover
> state machines are in place. The Xray core, AmneziaWG engine and TUN
> bridge remain pluggable artifacts you build yourself (see
> [Wiring in the proxy core](#wiring-in-the-proxy-core)).

## What makes it different (наши фишки)

- **Sealed-by-construction storage.** Profiles, subscriptions, settings
  and history live in a Ciphra database, never in SQLite/prefs. There is
  deliberately no "export to JSON" plaintext path.
- **Hardware-bound master key (StrongBox + Argon2id).** PIN → Argon2id →
  HKDF with a 32-byte secret wrapped by Android Keystore (StrongBox,
  then TEE, then a software fallback on emulators/CI). Chain of custody:
  PIN + StrongBox/TEE → Argon2id → HKDF → Ciphra passphrase → per-table
  keys. The master key never leaves the device.
- **Plausible deniability (decoy PIN).** Two independent PINs open two
  Ciphra namespaces (real profile vs clean decoy). The vault header is
  144 bytes of salt + AES-GCM slots with no magic; both namespaces are
  padded to the same size with CSPRNG bytes, so the hidden profile is
  cryptographically indistinguishable from random padding. A wrong PIN
  opens nothing.
- **Instant panic-wipe.** Destroys the real Keystore alias, shreds the
  real namespace, overwrites the real vault slot, and leaves only the
  decoy PIN working.
- **DPI traffic morphing.** A modular `(L_i, Δt_i)` engine aligns
  packet-length and inter-arrival histograms to Chrome QUIC / HTTPS
  profiles (WTF-PAD style, Wasserstein distance). Oversized tunnel
  frames are split toward the profile datagram size; padding and delay
  stay inside a per-profile budget. Idle periods emit **no** cover
  traffic.
- **Multi-transport auto-failover.** Live health probes hop
  AmneziaWG → VLESS-Reality → xHTTP/CDN when the route degrades or DPI
  drops the handshake. Kill switch is fail-closed: TUN stays up with no
  forwarder. Split tunneling covers apps **and** domain suffixes.
- **Tamper-evident audit log.** Every configuration change is appended
  to an `audit_log` table covered by Ciphra's hash chain.
- **Sealed backups.** Export is the encrypted namespace directory
  itself (a zip of ciphertext).
- **Kill switch & split tunneling.** System-enforced blocking mode plus
  per-app include/exclude lists and domain bypass rules.
- **The usual client table stakes.** vless / vmess / trojan / ss /
  AmneziaWG share links (REALITY and xHTTP included), subscriptions,
  TCP latency tests, LAN/geoip bypass, ad blocking via geosite.

## Architecture

```
┌────────────────────────────────────────────────────────────┐
│ app        Compose UI · PIN vault · VpnService             │
│            StrongBox/TEE wrap · failover probes · backup   │
├──────────────────────────────┬─────────────────────────────┤
│ core (pure JVM)              │ ciphra-android              │
│ share-link parsers           │ Kotlin CiphraDb wrapper     │
│ Xray config generator        │ JNI shim over ciphra.h      │
│ morphing (L_i, Δt_i)         │ libciphra.so (Rust engine)  │
│ failover state machine       │                             │
│ Argon2id · PIN namespaces    │                             │
├──────────────────────────────┴─────────────────────────────┤
│ pluggable artifacts (built from source, never vendored):   │
│ libxray.aar · AmneziaWG backend · TUN⇄SOCKS bridge         │
└────────────────────────────────────────────────────────────┘
```

- `core` is a pure-JVM Kotlin module with **zero third-party
  dependencies**. Morphing, failover, Argon2id, and the decoy/real
  PIN vault are unit-tested off-device (`CIPHRATUN_JVM_ONLY=1`).
- `ciphra-android` binds the real Rust engine through a JNI shim.
- `app` wires it together. The VPN service loads profiles from the
  unlocked namespace by id, so launch intents carry no server details.

## Building

```sh
# 1. Cross-compile the Ciphra engine for Android (once per Ciphra update):
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk
CIPHRA_REPO=../Ciphra ANDROID_NDK_HOME=$NDK ./scripts/build-ciphra-android.sh

# 2. Build the app:
./gradlew :app:assembleDebug        # or `gradle` if you have no wrapper yet
```

JVM-only development (parsers, morphing, failover, Argon2id, PIN vault —
no Android SDK needed):

```sh
CIPHRATUN_JVM_ONLY=1 gradle :core:test
```

### Wiring in the proxy core

The Go artifacts are not vendored — build them from source so your
supply chain for the data path is Go + upstream sources:

```sh
./scripts/fetch-libxray.sh   # builds libxray.aar into app/libs/
```

Then check `vpn/XrayEngine.kt` (`GoXrayEngine`) and
`vpn/AmneziaEngine.kt`. The TUN⇄SOCKS bridge (`vpn/TunBridge.kt`) has
the same seam shape.

Without these artifacts the app builds, runs, stores and syncs
everything — it just refuses to connect (or hops to the next
transport), with a message pointing here.

## Security notes

- First launch asks for a **real PIN** and a **decoy PIN**. They must
  differ. Unlock always runs Argon2id; a wrong PIN is indistinguishable
  from "no hidden namespace".
- Panic wipe is irreversible for the real profile. The decoy PIN
  continues to open the clean namespace.
- The Ciphra data dir is excluded from Android cloud backup / device
  transfer. Use the in-app sealed export instead.
- Morphing never injects cover packets on idle. It only reshapes
  packets the user already sent (split / pad / delay within budget).
- Failover with the kill switch on never falls back to the open
  network: exhausted transports hold the TUN with no forwarder.
- Split tunneling always excludes CiphraTun itself from the VPN to
  avoid routing loops. Domain suffixes in Settings → bypass domains
  are emitted as Xray `direct` rules.
- The engine itself is pre-audit v0 software; see Ciphra's README for
  the honest threat model. CiphraTun inherits it.

## Repository layout

```
core/            pure-JVM: models, parsers, Xray config, morphing,
                 failover, Argon2id, PIN namespaces, mini-JSON, SQL
ciphra-android/  JNI bridge to the Ciphra engine
app/             the Android application
scripts/         build-ciphra-android.sh, fetch-libxray.sh
```

## License

[Apache-2.0](LICENSE)
