# BLE Car Key Demo

A phone acts as a car key; an nRF52840 board acts as the car. The phone proves it holds a
hardware-backed private key, unlocked by a fingerprint or face, before the car opens.

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

> **Learning project.** The flow is inspired by public descriptions of digital car keys.
> It is **not** an implementation of the CCC Digital Key specification, is not compatible with
> it, and must not be used to protect a real vehicle.

## What it shows

| Feature | How |
|---|---|
| Key stays in hardware | P-256 key generated in Android Keystore, non-exportable, StrongBox when available |
| User presence | Every lock or unlock needs a biometric check; the check authorizes one signature |
| Mutual authentication | The car signs a challenge first; the phone signs the command second |
| Replay protection | Each challenge is random, single use, and expires after 30 seconds |
| Pairing with a man-in-the-middle check | Commit-then-reveal exchange, then the user compares a 6-digit code |
| Visible protocol | The app decodes and lists every message it sends and receives |

The app includes a **Replay attack** button. It captures the last accepted command and sends it
again; the car rejects it.

## Architecture

```mermaid
flowchart LR
  subgraph Phone["Android app (Kotlin)"]
    UI[Compose UI] --> C[KeyController]
    C --> KS[Android Keystore<br/>+ BiometricPrompt]
    C --> P1[":protocol module<br/>pure Kotlin"]
    C --> T1[BLE transport]
  end
  subgraph Car["nRF52840 (Zephyr, C)"]
    T2[BLE transport] --> Q[Message queue]
    Q --> SM[Protocol core<br/>state machine]
    SM --> PSA[PSA Crypto]
    SM --> NVS[Key store in flash]
    SM --> LED[Lock LED]
  end
  T1 <-->|"GATT: read PSM<br/>L2CAP channel: messages"| T2
```

- **GATT is used once**, to read which L2CAP channel (PSM) to open. Messages then use an L2CAP
  connection-oriented channel, which gives a byte stream with flow control.
- **The Bluetooth callback never does cryptography.** It copies the message to a queue; one worker
  thread owns the state machine, so the protocol core needs no locks.
- **The protocol core has no Zephyr or Bluetooth dependency.** It is tested without a radio.

## Unlock flow

```mermaid
sequenceDiagram
  participant U as User
  participant P as Phone
  participant C as Car
  P->>C: HELLO (key ID, phone nonce)
  C->>P: CHALLENGE (car nonce, car signature)
  Note over P: Verify the car's signature
  P->>U: Biometric prompt
  U->>P: Fingerprint or face
  P->>C: COMMAND (unlock, phone signature)
  Note over C: Discard the challenge,<br/>then verify the signature
  C->>P: RESULT (OK, unlocked)
```

Message formats: [docs/protocol.md](docs/protocol.md).
Threats, design choices and known gaps: [docs/security.md](docs/security.md).

## Repository layout

```
android/protocol   Message encoding, verification, pairing math (pure Kotlin, unit tested)
android/app        BLE transport, Keystore, UI
firmware/src       Zephyr application; bck_core.c is the protocol state machine
firmware/tests     Protocol core tests with real cryptography, run on a PC
docs               Protocol, security notes, demo guide
```

## Build and run

CI builds the APK and the firmware on every push; both are attached to the workflow run.
To build locally:

```sh
# Android: JDK 17 and Gradle 8.9, or open android/ in Android Studio
cd android && gradle :protocol:test :app:assembleDebug

# Firmware: inside a Zephyr v4.1.0 workspace
west build -b nrf52840dk/nrf52840 firmware -- -DEXTRA_CONF_FILE=crypto.conf
west flash
west twister -T firmware/tests -p native_sim
```

You need an nRF52840 DK and a phone with Android 10 or later and an enrolled strong biometric.
Step-by-step instructions: [docs/demo.md](docs/demo.md).

## Status

- [x] Protocol, firmware and app source
- [ ] CI build and tests green
- [ ] End-to-end run on hardware
- [ ] Demo video

## Possible next steps

NFC tap for a phone that is out of battery, UWB distance checks against relay attacks, key sharing
with limited rights, and message encryption.

## License

[MIT](LICENSE)
