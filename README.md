# bt-blast

Low-latency Bluetooth audio auto-connect and playback daemon for **Android 15 / 16 (HyperOS 3 & Motorola)** powered by **Termux + Shizuku (`rish`)** and a native DEX helper JAR (`bt_helper.jar`).

Instead of polling slow shell loops (`adb`, `termux-volume`, `dumpsys`, `uiautomator dump`), all hot loops run inside a single `app_process` Java daemon (`BtHelper`) over **one persistent `rish` session**:

- Auto-enables Bluetooth when disabled (`BLE_ON` / OFF).
- Discovers nearby **in-range** audio devices via dual-mode scanning (**BLE `startLeScan` on main `Looper.loop()`** + Classic `logcat` parsing for `HyperRemoteDevicesAdapter:D` and `bt_btif_dm:I`), filtered strictly by **Bluetooth device icon/class & audio profile UUIDs** (including car audio, headphones, headsets, earbuds, speakers — never unpairing saved audio devices).
- Permanently ignores HID/peripheral devices (**gamepads, controllers, keyboards, mice, watches, phones, laptops, TVs**) for the session without re-inspecting them; offline saved pairings are ignored in RAM instead of deleted, while actively connecting/connected HID devices are kicked and removed.
- Handles UI prompts in real time via `UiAutomation` (with `uiautomator` fallback):
  - Auto-taps **Pair** / **Pair & connect** on Just Works pairing prompts (unchecking contacts/messages access first).
  - Auto-taps **Don't allow** on standalone contacts/messages permission dialogs.
  - Auto-taps **Yes** / **Raise** / **OK** on **high-volume / safe hearing** warning dialogs.
  - Cancels **PIN entry (`EditText`)** dialogs and HID pairing prompts.
- Keeps Bluetooth media volume pinned at **100%** via `IAudioService.setStreamVolume` and auto-resumes paused playback via `ISessionManager` binder calls (~150 ms loop).
- On disconnect, immediately pauses media and sets volume to **0**, then resumes discovery.
- Clean `Ctrl+C` (`INT` / `TERM` / `HUP` / `EXIT`) shutdown that closes the stdin FIFO guard, cancels discovery, disconnects `UiAutomation`, and terminates all `rish` / `ShizukuShellLoader` / `bt_helper` processes.

## Tested Devices

| Device | OS / Build | Status |
| --- | --- | --- |
| **POCO X6 5G** (`garnet`) | HyperOS 3 (`OS3.0`) / Android 16 | Tested |
| **Motorola Edge 40 Neo** (`manaus`) | Android 15 (SDK 35, `V1TMS35H.3-45-3-2-11`) | Tested |

---

## Repository Layout

```text
bt-blast/
├── bt_blast.sh          # Thin Termux launcher, JAR deployer, and clean Ctrl+C / rish manager
├── build.sh             # One-command build & DEX packaging script (--clean, --install)
├── jar/
│   └── BtHelper.java    # Pure-reflection Java daemon executed via Android app_process
├── dist/
│   └── bt_helper.jar    # Packaged DEX JAR (built from jar/BtHelper.java with javac + d8)
├── .gitignore
└── README.md
```

---

## Requirements

- **Termux** on Android (tested on **POCO X6 5G**, HyperOS 3 / Android 16, and **Motorola Edge 40 Neo**, Android 15)
- **Shizuku** running and **`rish`** configured in Termux (`command -v rish`)
- *Only if rebuilding `dist/bt_helper.jar` from source:*
  ```bash
  pkg install openjdk-21 d8
  ```
- *Note for HyperOS / MIUI:* enable **USB debugging (Security settings)** / `persist.security.adbinput` if falling back to `input tap` when `UiAutomation` is unavailable.

---

## Quick Start

```bash
git clone https://github.com/ForgedSengoku/bt-blast.git
cd bt-blast
chmod +x build.sh bt_blast.sh
./build.sh --install
~/bt_blast.sh
```

`./build.sh --install` compiles `jar/BtHelper.java` into `dist/bt_helper.jar`, copies it to `~/.bt_helper.jar`, and installs `bt_blast.sh` to `~/bt_blast.sh`.

*(If you want to skip rebuilding, copy `dist/bt_helper.jar` to `~/.bt_helper.jar` and run `./bt_blast.sh`.)*

---

## How the JAR Is Built & Packaged

`BtHelper.java` uses **no external Android SDK JAR stubs** — it binds directly to Android framework APIs at runtime using reflection (`ServiceManager`, `IBluetoothManager`, `IBluetoothA2dp`, `IBluetoothHidHost`, `IAudioService`, `ISessionManager`, and `UiAutomation`).

Packaging happens in two steps (automated by [`build.sh`](build.sh)):

1. **Compile to Java 11 bytecode** into `build/classes/`:
   ```bash
   javac --release 11 -Xlint:unchecked -d build/classes jar/BtHelper.java
   ```
2. **Convert `.class` files to Android DEX inside a JAR** using `d8`:
   ```bash
   d8 --min-api 26 --output dist/bt_helper.jar build/classes/*.class
   ```

The resulting `dist/bt_helper.jar` contains a single `classes.dex` archive that Android's `app_process` can load directly under Shizuku (`uid=2000`, `com.android.shell`).

### Runtime Deployment

When `bt_blast.sh` starts, it reads `$HOME/.bt_helper.jar` and compares its byte size against `/data/local/tmp/bt_helper.jar` via `rish`. If missing or outdated, it streams the JAR into `/data/local/tmp/bt_helper.jar` with `chmod 666`, then runs:

```sh
CLASSPATH=/data/local/tmp/bt_helper.jar exec /system/bin/app_process /data/local/tmp --nice-name=bt_helper BtHelper daemon 4000 5 Unknown "" --watch-stdin
```

A private FIFO keeps daemon stdin open; closing it on `Ctrl+C` signals immediate EOF shutdown inside Java before `pkill` cleans up any lingering `rish` processes.

---

## Usage & Configuration

```bash
# Default continuous loop
./bt_blast.sh

# Explicit stop (pauses media, sets volume to 0, sweeps HID, kills all rish)
./bt_blast.sh stop
# Also accepts: false | 0 | off | no | disconnect | disconnected

# Optional Tasker arguments: $2 = DEVICE_NAME hint, $3 = FOREGROUND_APP hint
./bt_blast.sh loop "Unknown" "YouTube"
```

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `SCAN_TIMEOUT_MS` | `4000` | Bluetooth discovery window per cycle (ms) |
| `BLACKLIST_TTL` | `5` | Temporary in-RAM blacklist TTL (seconds) for transient failures or PIN dialogs |
| `MIN_API` | `26` | Minimum Android API level passed to `d8` during `./build.sh` |

### Direct `BtHelper` Subcommands (via `rish`)

If you want to invoke the JAR manually inside `rish`:

```bash
rish -c "CLASSPATH=/data/local/tmp/bt_helper.jar app_process /data/local/tmp BtHelper vol-get"
rish -c "CLASSPATH=/data/local/tmp/bt_helper.jar app_process /data/local/tmp BtHelper vol-max"
rish -c "CLASSPATH=/data/local/tmp/bt_helper.jar app_process /data/local/tmp BtHelper vol-zero"
rish -c "CLASSPATH=/data/local/tmp/bt_helper.jar app_process /data/local/tmp BtHelper list 4000"
rish -c "CLASSPATH=/data/local/tmp/bt_helper.jar app_process /data/local/tmp BtHelper disconnect-hid"
rish -c "CLASSPATH=/data/local/tmp/bt_helper.jar app_process /data/local/tmp BtHelper stop"
```

---

## Device Filtering & Security

Bluetooth discovery uses Android's **Class of Device (the device icon)** and **profile UUIDs** rather than loose brand/name matching:

| Icon / Class | Code | Action |
| --- | --- | --- |
| Headset / Earbuds | `0x0404` | Allowed |
| Handsfree | `0x0408` | Allowed |
| Loudspeaker | `0x0414` | Allowed |
| Headphones | `0x0418` | Allowed |
| Portable Audio | `0x041C` | Allowed |
| Car Audio | `0x0420` | Allowed |
| Hi-Fi Audio | `0x0428` | Allowed |
| Generic / Uncategorized (`0x1F00`, `0x0400`, `null`) | — | Allowed **only** if `A2DP`/`HFP`/`HSP`/`LE Audio` UUID or class profile matches; otherwise skipped |
| HID / Peripherals (keyboards, mice, gamepads, controllers) | `0x0500` / `PROFILE_HID` / `00001124-` / `00001812-` | **Permanently blacklisted** (RAM, session lifetime), disconnected, HID policy set to `FORBIDDEN`, and removed |
| Computers, phones, TVs, cameras, watches, toys, imaging, health | various | **Permanently blacklisted** (RAM, session lifetime) |

- **No permanent disk blacklist:** both the session-permanent HID list (`permanentBlocked`) and the TTL failure/PIN list (`blacklistUntil`) live strictly in RAM.
- **No wasted re-inspection:** once a gamepad/keyboard/controller/HID device is detected, its MAC and name are skipped before calling `getRemoteDevice()`, `getBluetoothClass()`, or `hasHidUuid()` on subsequent scans.
- **No unpairing saved audio devices:** out-of-range or timed-out audio devices are never unpaired — only blocked HID/peripherals are removed.
- **Single unified JAR with automatic runtime detection (`detectHyperOs()`):**
  - `BtHelper` automatically detects **HyperOS / MIUI** (`ro.mi.os.version.name`, `ro.miui.ui.version.name`, or Xiaomi/Redmi/POCO manufacturer) vs **AOSP / Motorola** at startup and branches internally:
  - **HyperOS 3 (POCO X6 5G):** runs directly on the main thread (no `Looper.loop()` hijack, no `startLeScan()`), discovers via `logcat -s HyperRemoteDevicesAdapter:D`, caches discovered names in `lastDiscoveredNames` (plus `getAlias()` and alternate `deviceName=`/`name=` log formats) so newly discovered devices don't lose their name when `getName()` returns `null`.
  - **Motorola Edge 40 Neo (Android 15) / AOSP:** pumps `Looper.loop()` on the main thread for native BLE `startLeScan()` (complete/shortened name, 16-bit UUID, and Appearance HID/Audio parsing), and resolves redacted `bt_btif_dm:I` suffixes (`xx:xx:xx:xx:XX:YY`) against bonded/recent devices, `dumpsys bluetooth_manager`, `dumpsys audio`, and Telecom/MR2 logcat (cross-checked with `shim::legacy::record`).
  - `app_process` cannot receive `ACTION_FOUND` broadcasts on either HyperOS 3 or Motorola Android 15 (`ActivityManagerService` drops broadcasts for unmanaged `app_process` callers).
  - **Offline saved devices:** `disconnect-hid` only kicks and removes *actively connecting/connected* HID/peripherals; offline saved devices are permanently ignored in RAM without deleting user pairings.

---

## Troubleshooting

- **`Request timeout. The connection between the current app (com.termux) and Shizuku app may be blocked...`**
  - Open **Shizuku**, confirm it is running, and disable battery optimization for both **Termux** and **Shizuku**.
- **`UI_WATCHER: Fallback mode (...)`**
  - `UiAutomation` could not bind (e.g., another `UiAutomation` client is active or restricted on your ROM). `BtHelper` automatically falls back to `dumpsys window displays` + `uiautomator dump` + `input tap`.
- **Car stereo / headset asks for a PIN**
  - Any pairing dialog containing an `EditText` input is automatically cancelled and temporarily blacklisted for `BLACKLIST_TTL` seconds.
- **Rebuilding after editing `jar/BtHelper.java`**
  - Run `./build.sh --clean --install` and restart `bt_blast.sh`. It auto-pushes the updated JAR whenever the byte size changes.

---

## Disclaimer

This project is intended for personal experimentation and authorized devices only. Be respectful of other people's Bluetooth devices and local laws.
