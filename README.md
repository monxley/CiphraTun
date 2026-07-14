# CiphraTun

**A V2RayTun-class Android client where every byte of configuration is
sealed inside [Ciphra](https://github.com/monxley/Ciphra) — the
encrypted-by-default SQL database.**

Xray-family clients keep your most sensitive material — server addresses,
UUIDs, passwords, subscription URLs, connection history — in plaintext
SQLite or SharedPreferences. CiphraTun stores *all* of it in Ciphra:
row values, column names and even table names reach flash only as
ChaCha20-Poly1305 ciphertext, keyed from the hardware Keystore. Grep
`/data/data/app.ciphratun` all you want; there is no plaintext in it.

> **Status: v0 scaffold.** The storage layer, protocol parsers, config
> generator, VPN service and UI are in place; the Xray core and TUN
> bridge are pluggable artifacts you build yourself (see
> [Wiring in the proxy core](#wiring-in-the-proxy-core)).

## What makes it different (наши фишки)

- **Sealed-by-construction storage.** Profiles, subscriptions, settings
  and history live in a Ciphra database, never in SQLite/prefs. There is
  deliberately no "export to JSON" plaintext path.
- **Hardware-rooted key, nothing to phish.** On first launch a random
  32-byte passphrase is generated and wrapped by an AES-256-GCM key in
  the Android Keystore (StrongBox when available). Chain of custody:
  Keystore → Argon2id → HKDF → per-table keys. The passphrase is never
  typed, displayed or synced.
- **Tamper-evident audit log.** Every configuration change — profile
  added, subscription refreshed, tunnel started, backup exported — is
  appended to an `audit_log` table covered by Ciphra's hash chain, in
  the same atomic commit as the change itself. History can't be quietly
  rewritten.
- **Sealed backups.** Export is the encrypted database directory itself
  (a zip of ciphertext) — safe to drop into any cloud. Restore verifies
  nothing less than the whole engine does.
- **Atomic subscription refresh.** A subscription update is one Ciphra
  transaction: `BEGIN; DELETE old; INSERT new; COMMIT`. A crash
  mid-refresh can't leave a half-updated server list.
- **App lock.** Optional biometric / device-credential gate before the
  UI opens the sealed database.
- **Kill switch & split tunneling.** System-enforced blocking mode plus
  per-app include/exclude lists.
- **The usual client table stakes.** vless / vmess / trojan / ss share
  links (REALITY included), base64 and plaintext subscriptions, TCP
  latency tests, share-back as URI, LAN/geoip bypass, ad blocking via
  geosite.

## Architecture

```
┌────────────────────────────────────────────────────────────┐
│ app        Compose UI · VpnService · Keystore vault        │
│            sealed backup · subscriptions · audit           │
├──────────────────────────────┬─────────────────────────────┤
│ core (pure JVM)              │ ciphra-android              │
│ share-link parsers           │ Kotlin CiphraDb wrapper     │
│ Xray config generator        │ JNI shim over ciphra.h      │
│ dependency-free JSON codec   │ libciphra.so (Rust engine)  │
├──────────────────────────────┴─────────────────────────────┤
│ pluggable artifacts (built from source, never vendored):   │
│ libxray.aar (Xray core) · TUN⇄SOCKS bridge                 │
└────────────────────────────────────────────────────────────┘
```

- `core` is a pure-JVM Kotlin module with **zero third-party
  dependencies** (in Ciphra's spirit) — parsers and config generation
  are unit-tested off-device.
- `ciphra-android` binds the real Rust engine (`ciphra-ffi`'s C ABI)
  through a ~150-line JNI shim. All calls are serialized through one
  executor because Ciphra handles are single-threaded.
- `app` wires it together. The VPN service loads profiles from the
  sealed DB by id, so launch intents carry no server details.

## Building

```sh
# 1. Cross-compile the Ciphra engine for Android (once per Ciphra update):
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk
CIPHRA_REPO=../Ciphra ANDROID_NDK_HOME=$NDK ./scripts/build-ciphra-android.sh

# 2. Build the app:
./gradlew :app:assembleDebug        # or `gradle` if you have no wrapper yet
```

JVM-only development (parsers, config generator — no Android SDK needed):

```sh
CIPHRATUN_JVM_ONLY=1 gradle :core:test
```

### Wiring in the proxy core

The Go artifacts are not vendored — build them from source so your
supply chain for the data path is Go + upstream sources:

```sh
./scripts/fetch-libxray.sh   # builds libxray.aar into app/libs/
```

Then check `vpn/XrayEngine.kt` (`GoXrayEngine`) — it binds to the AAR
reflectively and is the only file that knows the artifact's API. The
TUN⇄SOCKS bridge (`vpn/TunBridge.kt`) has the same seam shape; use
hev-socks5-tunnel or a libXray build with the bridge included.

Without these artifacts the app builds, runs, stores and syncs
everything — it just refuses to connect, with a message pointing here.

## Security notes

- The Ciphra data dir is excluded from Android cloud backup / device
  transfer: its key lives in hardware and never leaves the device, so a
  transferred copy would be unreadable anyway. Use the in-app sealed
  export instead.
- The engine itself is pre-audit v0 software; see Ciphra's README for
  the honest threat model. CiphraTun inherits it.
- Split tunneling always excludes CiphraTun itself from the VPN to
  avoid routing loops.

## Repository layout

```
core/            pure-JVM: models, parsers, Xray config, mini-JSON, SQL quoting
ciphra-android/  JNI bridge to the Ciphra engine
app/             the Android application
scripts/         build-ciphra-android.sh, fetch-libxray.sh
```

## License

[Apache-2.0](LICENSE)
