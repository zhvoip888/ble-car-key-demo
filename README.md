# Car Key Compatibility Debug Tool

A test setup for debugging Bluetooth LE compatibility between phones and a digital car key receiver.
An Android app acts as the key and an nRF52840 board acts as the car. The app shows every message,
the board logs its side, and a sniffer capture shows what went over the air.

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

> **Learning project.** It uses its own small protocol, inspired by public descriptions of digital
> car keys. It is **not** an implementation of the CCC Digital Key specification, cannot test CCC
> products, and must not be used to protect a real vehicle.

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

## Debugging phone compatibility with a sniffer

Phones differ in how they scan, connect and open L2CAP channels. The app log and the serial log each
show one side; an over-the-air capture shows which side stopped following the exchange. This demo
does not encrypt the link, so every layer can be read without a link key.

**Decode one layer at a time.** The first layer that looks wrong is where to start:

| Layer | What to check in the capture | If it is wrong |
|---|---|---|
| Advertising | Flags and the 128-bit service UUID; device name in the scan response | The phone's scan filter never matches |
| Connection | `CONNECT_IND`, then feature, data length and PHY exchanges | Unanswered procedure, or a disconnect with a reason code |
| GATT | Read of the PSM characteristic: 2 bytes, little-endian | Wrong PSM, or service data cached by the phone |
| L2CAP signaling (CID `0x0005`) | Credit-based connection request `0x14` and response `0x15`: PSM, MTU, MPS, credits, result | The channel is refused, or stalls without credits |
| L2CAP data (CID `0x0040`-`0x007F`) | Each message fits in one K-frame | The car does not reassemble segmented messages |
| Application | Version, type and length, then the order HELLO, CHALLENGE, COMMAND, RESULT | See [docs/protocol.md](docs/protocol.md) |

For example, HELLO starts like this inside the L2CAP frame:

```
1E 00   L2CAP length: 30
40 00   Channel ID (assigned per connection)
1C 00   SDU length: 28
01      Protocol version
10      Type: HELLO
00 18   Payload length: 24, then key ID (8) and phone nonce (16)
```

**Compare phones.** Capture the same steps (connect, pair, unlock, lock) with a phone that works and
one that does not, line both up at `CONNECT_IND`, and look for the first difference. Match the
capture to the serial log at *Phone connected* and *Message channel open*.

## Status

- [x] Protocol, firmware and app source
- [x] CI build and tests green
- [ ] End-to-end run on hardware
- [ ] Sniffer captures compared across phones
- [ ] nRF52840 as sniffer and packet simulator
- [ ] Demo video

## Next step: nRF52840 as sniffer and packet simulator

The plan is to use the same low-cost board in two roles:

| Role | Firmware | What it does |
|---|---|---|
| Sniffer | nRF Sniffer for Bluetooth LE, with Wireshark | Captures the traffic between a phone and a car |
| Simulator | This project | Plays the car, sending packets with the captured timing and sizes |

1. **Capture** a phone and a car with the board as sniffer.
2. **Extract** how the car behaves: reply times, packet sizes, message order and disconnects.
3. **Simulate** that car with the board, so the problem can be repeated without the car.
4. **Adapt and test** the app against the simulated car.

One board has one radio, so it takes one role at a time. A second board can capture while the first
one simulates.

Encrypted links can be decoded with the LTK, which can be read from the phone's Bluetooth HCI log. The
capture must include the start of encryption. Use only your own test devices, and never publish a log
that contains an LTK.

Nonces and signatures are generated fresh each time, because the protocol rejects replayed ones.

This is planned work and is not available yet.

Later ideas: NFC tap for a phone that is out of battery, UWB distance checks against relay attacks,
key sharing with limited rights, and message encryption.

## License

[MIT](LICENSE)
