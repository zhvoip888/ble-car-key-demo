# Demo guide

## Set up

1. Download `car-firmware` and `car-key-apk` from the latest successful workflow run.
2. Flash the board: `nrfjprog --program zephyr.hex --sectorerase --verify --reset`
3. Open the board's serial port at 115200 baud.
4. Install `app-debug.apk` on a phone with Android 10 or later and an enrolled strong biometric.

`--sectorerase` leaves stored keys in place. To start clean, press button 4 after flashing.

| Board | Meaning |
|---|---|
| LED 1 | Phone connected |
| LED 2 | Unlocked |
| LED 3 | Pairing open |
| Button 1 | Open pairing; press again to confirm the code |
| Button 4 | Erase all paired phones |

## Pair

1. Press button 1. LED 3 turns on.
2. In the app, tap **Connect**, then **Pair**.
3. Compare the code in the app with the code on the serial console.
4. If they match, tap **Codes match** and press button 1 on the board.

## Show it working

1. Tap **Unlock** and approve the biometric prompt. LED 2 turns on.
2. Tap **Lock** and approve. LED 2 turns off.
3. Tap **Replay attack**. The app resends the last command; the car answers with *signature check
   failed* and LED 2 does not change.
4. Press button 4, then tap **Unlock**. The car answers *unknown key*.

## Hardware test checklist

| # | Test | Expected | Result |
|---|---|---|---|
| 1 | Connect | LED 1 on, log shows the PSM | |
| 2 | Pair with pairing closed | Rejected: pairing is not open | |
| 3 | Pair, codes match | Phone stored, code identical on both sides | |
| 4 | Unlock, lock | LED 2 follows | |
| 5 | Cancel the biometric prompt | No command sent, LED 2 unchanged | |
| 6 | Wait over 30 s at the prompt | Rejected: expired | |
| 7 | Replay attack | Rejected: signature check failed | |
| 8 | Reset the board, reconnect, unlock | Works without pairing again | |
| 9 | Button 4, unlock | Rejected: unknown key | |
| 10 | Walk out of range, return, connect | Reconnects | |
