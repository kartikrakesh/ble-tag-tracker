# BLE Tag Tracker

A Bluetooth Low Energy (BLE) tracker built with an ESP32-WROOM and a React Native Android app.
Nearby phones running the app in Finder mode report the tag's approximate position, and the
owner's phone uses signal strength (RSSI) to find it at close range.

## How it works

1. The ESP32 tag broadcasts an ID that changes every 15 minutes, derived from a secret 32-byte key.
2. A phone in **Finder** mode hears the tag, encrypts its own location, and uploads it to Firebase.
3. The **Owner** phone, which holds the same key, downloads and decrypts the location and shows it on a map.
4. When the tag is close, the app switches to close-range finding using RSSI.

## Project structure

```
Arduino Code/
  BLE_Tracker.ino      ESP32 firmware
  generate_keys.py     Generates the tag's secret key
BLE_Tracker/           React Native app
```

## Step 1: Generate the secret key with Python

Every tag needs its own secret key. No key is included in this repository, so generate one first.

**You need:** Python 3 ([python.org](https://www.python.org/downloads/))

```bash
cd "Arduino Code"
python generate_keys.py
```

Keep the generated key private. You need the same 32-byte key in two places, in two formats:

| Where | Format | Example (not a real key) |
|---|---|---|
| ESP32 firmware | 32 hex bytes | `0x01, 0x02, 0x03, ...` |
| Android app | 64 hex characters, no spaces | `010203...` |

> **Never commit your real key.** Anyone who has it can decrypt the tag's location.

## Step 2: Flash the ESP32

1. Install the [Arduino IDE](https://www.arduino.cc/en/software) and add the **esp32 by Espressif Systems** board package.
2. Open `Arduino Code/BLE_Tracker.ino`. If the IDE offers to move it into a folder named `BLE_Tracker`, accept.
3. Put your generated key in the firmware's key array.
4. Select **ESP32 Dev Module** and the correct port, then click **Upload**.

The tag starts advertising when it is powered on.

## Step 3: Set up the Android app

1. Create a Firebase project with **Firestore**, **Anonymous Authentication** and **App Check** enabled.
2. Add an Android app to it, then save its `google-services.json` in `BLE_Tracker/android/app/`.
3. Create `BLE_Tracker/secrets.ts` with your own App Check debug token, and register the same token in the Firebase console:

   ```ts
   export const APP_CHECK_DEBUG_TOKEN = 'YOUR_DEBUG_TOKEN';
   ```

4. Install and run the app on a connected Android phone:

   ```bash
   cd BLE_Tracker
   npm install
   npx react-native run-android
   ```

## Step 4: Pair and track

1. Open the app, choose **Owner**, and paste the 64-character key.
2. Bring the tag close so the app can sync its clock.
3. On a second phone, choose **Finder** to report the tag's position.
4. Use the map to get near the tag, then **Find nearby** to locate it.

## Security

- Locations are encrypted on the phone with XChaCha20-Poly1305 before upload.
- Tag IDs are derived with HMAC-SHA256 and change every 15 minutes.
- Keep `google-services.json`, `secrets.ts` and your tag key out of Git.

## Author

Kartik Rakesh ([@kartikrakesh](https://github.com/kartikrakesh))
