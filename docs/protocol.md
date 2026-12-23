# Protocol

## Transport

| Item | Value |
|---|---|
| Service UUID | `7a1c0001-5b7e-4c0a-9d53-2f6e8b9a4c10` |
| PSM characteristic (read) | `7a1c0002-5b7e-4c0a-9d53-2f6e8b9a4c10`, 2 bytes, little-endian |
| Message channel | L2CAP connection-oriented channel on that PSM |

The PSM is assigned at boot, so the phone must read it on each connection.

## Frame

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Version, `0x01` |
| 1 | 1 | Type |
| 2 | 2 | Payload length, big-endian, at most 124 |
| 4 | n | Payload |

The car expects exactly one frame per L2CAP SDU. The phone reads a byte stream and reassembles
frames from the length field.

## Messages

| Type | Name | Direction | Payload |
|---|---|---|---|
| `0x01` | PAIR_COMMIT | phone to car | commitment (32) |
| `0x02` | PAIR_CAR | car to phone | car public key (65), car nonce (16) |
| `0x03` | PAIR_REVEAL | phone to car | phone public key (65), phone nonce (16) |
| `0x04` | PAIR_RESULT | car to phone | status (1), key ID (8) |
| `0x10` | HELLO | phone to car | key ID (8), phone nonce (16) |
| `0x11` | CHALLENGE | car to phone | car nonce (16), signature (64) |
| `0x12` | COMMAND | phone to car | action (1), signature (64) |
| `0x13` | RESULT | car to phone | status (1), lock state (1) |
| `0x7F` | ERROR | car to phone | status (1) |

Actions: `0x01` unlock, `0x02` lock. Lock state: `0x00` unlocked, `0x01` locked.

| Status | Meaning |
|---|---|
| `0x00` | OK |
| `0x01` | Malformed or unexpected frame |
| `0x02` | Pairing is not open |
| `0x03` | Unknown key |
| `0x04` | No active challenge |
| `0x05` | Signature or commitment check failed |
| `0x06` | Challenge or pairing window expired |
| `0x07` | No free key slot |
| `0x08` | Internal error |

## Cryptography

Keys are NIST P-256. Public keys are uncompressed points (65 bytes, first byte `0x04`). Signatures
are ECDSA with SHA-256, encoded as `r || s` (64 bytes). `||` is concatenation and labels are ASCII
without a terminator.

```
key_id     = first 8 bytes of SHA-256(phone_public_key)
car_id     = first 8 bytes of SHA-256(car_public_key)
commitment = SHA-256("BCK1-commit" || phone_public_key || phone_nonce)
code       = first 4 bytes of SHA-256("BCK1-sas" || phone_public_key || car_public_key
                                      || phone_nonce || car_nonce), big-endian, mod 1000000
challenge signature covers "BCK1-car" || key_id || phone_nonce || car_nonce
command signature covers   "BCK1-cmd" || action || key_id || car_id || phone_nonce || car_nonce
```

Known-answer values used by both test suites are in [vectors.json](vectors.json).

## Pairing

1. The user presses button 1 on the car. Pairing opens for 60 seconds, for one attempt.
2. The phone sends PAIR_COMMIT. The car replies with PAIR_CAR.
3. The phone sends PAIR_REVEAL. The car checks it against the commitment.
4. Both sides show the 6-digit code. If the codes match, the user presses button 1 on the car and
   confirms in the app.
5. The car stores the phone's key and sends PAIR_RESULT. The phone stores the car's key only after
   the user has confirmed in the app.

## Car state machine

```mermaid
stateDiagram-v2
  [*] --> Idle
  Idle --> Challenged: HELLO, known key
  Challenged --> Challenged: HELLO, new challenge
  Challenged --> Idle: COMMAND, accepted or rejected
  Idle --> WaitReveal: PAIR_COMMIT, pairing open
  WaitReveal --> WaitConfirm: PAIR_REVEAL, commitment valid
  WaitReveal --> Idle: PAIR_REVEAL, commitment invalid
  WaitConfirm --> Idle: button 1, or window expired
```

A disconnect returns the car to Idle from any state.
