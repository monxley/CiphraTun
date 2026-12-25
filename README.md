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

## Real-World Usage Examples

CiphraTun is configured in the app, not through a config file on disk: profiles and tunnel settings are stored sealed in Ciphra. The links below use documentation hosts and the RFC 5737 address `203.0.113.10`, with placeholder secrets.

### 1. Build the debug APK

```sh
git clone https://github.com/monxley/CiphraTun && cd CiphraTun
git clone https://github.com/monxley/Ciphra ../Ciphra

rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk
CIPHRA_REPO=../Ciphra ANDROID_NDK_HOME=$ANDROID_NDK_HOME ./scripts/build-ciphra-android.sh

./gradlew :app:assembleDebug
# debug APK lands under app/build/outputs/apk/debug/
adb install -r app/build/outputs/apk/debug/<debug-apk>.apk
```

Logic that does not need a device (parsers, morphing, failover, Argon2id, PIN vault):

```sh
CIPHRATUN_JVM_ONLY=1 gradle :core:test
```

Without `libxray.aar` and the AmneziaWG backend the app still installs, stores profiles and applies settings, but it refuses to connect (see [Wiring in the proxy core](#wiring-in-the-proxy-core)).

### 2. DPI morphing and multi-transport failover

Import one profile per transport. The failover chain classifies them from the sealed profile itself and orders them AmneziaWG → VLESS-Reality → xHTTP/CDN:

```text
awg://<AWG_PRIVATE_KEY>@203.0.113.10:51820?publickey=<AWG_PEER_PUBLIC_KEY>&jc=4&jmin=40&jmax=70#awg-edge
vless://<YOUR_UUID>@reality.example.com:443?type=tcp&security=reality&sni=www.example.com&fp=chrome&pbk=<REALITY_PUBLIC_KEY>&sid=<SHORT_ID>&flow=xtls-rprx-vision#reality-edge
vless://<YOUR_UUID>@cdn.example.com:443?type=xhttp&security=tls&path=%2Fxhttp&host=cdn.example.com#xhttp-cdn
```

Then open **Settings**:

1. Turn on **Auto-failover (AmneziaWG → Reality → xHTTP)**. It is on by default (`auto_failover`).
2. Under **Traffic morphing profile**, pick `quic-chrome` (default), `https-chrome`, or `off`.
3. Optionally turn on **Kill switch (block non-VPN traffic)**. With it on, an exhausted failover chain keeps the TUN up with no forwarder instead of falling back to the open network.
4. Tap **Save tunnel settings**.

The stored keys are `morph_profile` (`off`, `quic-chrome`, `https-chrome`) and `auto_failover` (`true` / `false`). Morphing only reshapes packets the tunnel already sends, within the profile budget (`quic-chrome`: at most 256 pad bytes and 24 ms delay), and sends no cover traffic while idle.

### 3. Normal PIN and decoy PIN

1. On first launch the screen **Set real and decoy PINs** asks for **Real PIN** and **Decoy PIN**. Both must be non-empty and different; the button stays disabled otherwise.
2. Later, **Enter PIN** accepts either one:
   - the real PIN opens the hidden namespace with your real profiles;
   - the decoy PIN opens the clean decoy namespace.
   A wrong PIN opens nothing, and the failure does not reveal whether a hidden namespace exists.
3. **Settings** shows `Namespace: …`. **Panic wipe** destroys the real Keystore key and the real namespace; afterwards only the decoy PIN opens the app, and the screen reports `Panic wipe complete`.


## License

[Apache-2.0](LICENSE)
