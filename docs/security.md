# Security notes

## What the design defends against

| Threat | Defense |
|---|---|
| Recording an unlock and replaying it | The car discards the challenge before it checks the signature, so each challenge can be used once |
| Changing "lock" to "unlock" in transit | The action is covered by the phone's signature |
| Using a signature on a different car | The car's ID is covered by the phone's signature |
| A fake car collecting signatures | The phone verifies the car's signature before it asks for a biometric check |
| Copying the key from the phone | The private key is generated in Android Keystore and cannot be exported |
| Someone else using an unlocked phone | Each signature needs a strong biometric check |
| Man in the middle during pairing | The phone commits to its nonce before it sees the car's, so an attacker has about a one in a million chance of matching the code per attempt |
| Pairing without access to the car | Pairing needs a button press on the car, twice |

## Known gaps

- **Relay attacks are not prevented.** Two attackers can forward messages between a distant phone and
  the car. The biometric check means the owner must approve the unlock, but nothing measures
  distance. Bluetooth signal strength is not a safe substitute, because an attacker can amplify it.
  Secure ranging, such as UWB, addresses this.
- **The car's private key is stored in plain flash.** A product would use a secure element or a
  protected key store.
- **Messages are authenticated but not encrypted.** An observer can see the key ID and track a phone,
  and can see which action was requested.
- **RESULT and ERROR are not signed.** An active attacker could show the phone a false lock state, but
  could not change the real one.
- **No protection against jamming or battery-drain attacks.**
- **Revocation needs access to the car.** Button 4 erases all keys. There is no server.

## Why these choices

**Why an application-level protocol instead of Bluetooth bonding?** Bonding protects the link between
two devices. It does not prove that the user approved this action, and Android does not let an app
bind a bond to a biometric check.

**Why does the car sign first?** The phone can reject an unknown car before it shows a biometric
prompt, so a fake car cannot trigger one.

**Why signatures and not a shared secret?** The car only stores public keys for its phones. Reading
the car's key list does not let an attacker impersonate a phone.
