# Android Pilot (`android-pilot`)

**Owner-only, one-step-at-a-time control of the visible screen of one pinned, physical Android
device, for [Hermes Agent](https://github.com/NousResearch/hermes-agent).**

> **Community plugin.** Android Pilot is an independent plugin for Hermes Agent. It is not made,
> endorsed or supported by Nous Research.

Android Pilot gives the agent a single tool, `android_pilot`, that can take a private screenshot,
tap, long-press, swipe/scroll, press home/back/recents and type short plain text on **one** Android
phone or tablet that you pinned yourself over a USB ADB link. Optionally, the **same** pinned
device can be reached over wireless ADB on a private Wi-Fi or Tailscale network.

The tool is **unarmed by default** and invisible to the model until you arm it from a local
terminal with a short time limit. There is no shell, no app launching by intent, no file access and
no background work.

- [What it can do](#what-it-can-do)
- [Safety model](#safety-model) and [threat model](#threat-model)
- [Case study: the author's own Hermes](#case-study-the-authors-own-hermes)
- [Requirements](#requirements)
- [Install](#install) and [first use](#first-use)
- [Wireless ADB (Wi-Fi / Tailscale, opt-in)](#wireless-adb-wi-fi--tailscale-opt-in)
- [Configuration](#configuration)
- [State files](#state-files)
- [Known limitations](#known-limitations)
- [Development and tests](#development-and-tests)

## First exercise / Uji pertama

On your own paired phone, open the [public book catalogue](https://app.santrionline.com/kitab) manually. Hide notifications first. Ask the agent:

> Sebutkan satu judul yang terlihat di layar. Jangan ketuk, gulir, atau buka tautan. Berhenti setelah menjawab.

Compare its answer with the screen before allowing another action. Keep captures private. [Explore Indonesian AI tutorials](https://app.santrionline.com/tutor/santribot-asisten-ai).

## What it can do

| `android_pilot` action | What it does |
|---|---|
| `status` | Arm status (does not touch the device) |
| `screenshot` | One screenshot, kept in memory only (downscaled to at most 1280 px). Refused while locked or when a sensitive app is in front |
| `tap` | Tap at (x, y) in device pixels. Apps are opened by tapping their icons |
| `long_press` | Press and hold for 500–2000 ms |
| `swipe` / `scroll` | Free swipe, or scroll up/down/left/right |
| `key` | Only `home`, `back`, `recents` |
| `text` | Short plain text (1–64 characters: letters, digits, space, `. , -`). Refused if it contains 4+ consecutive digits or words such as password/PIN/OTP/code |
| `record_start` | Start a screen recording (`seconds` 1–900). Android's `screenrecord` stops at 180 s, so longer recordings are chained 180 s segments joined with `ffmpeg -c copy` (needs `ffmpeg` on the host; a cut of under a second per join). Bit rate adapts to keep the file ≤ ~45 MB (2 Mbit/s up to 180 s, 400 kbit/s at 900 s). The foreground is checked every 3 s. Refused while locked or on a sensitive screen. Other actions keep working while it records |
| `record_stop` | Stop the recording, copy the mp4 to `$HERMES_HOME/android-pilot/recordings/` (0600), delete it from the device, and return `MEDIA:<path>` for the gateway to send. Also works after the arm window ended |
| `disarm` | Disarm immediately (the model may always disarm, never arm). A running recording is stopped and discarded |

`capture_after: true` takes one screenshot after a step, within the per-message screenshot budget.

If a sensitive or locked screen appears while a recording runs (after a gesture, or because someone
opened such an app by hand, caught by the 3-second foreground check), the whole recording is stopped
and deleted from the device without being copied: sensitive screens are never kept on disk.

## Safety model

Every rule below fails closed: if the plugin cannot prove a condition, the action is refused.

**Arming is a human act at a local terminal.**
- `hermes android-pilot trust` (pin a device) and `hermes android-pilot arm` (allow control for
  1–30 minutes, hard cap 60) need an interactive TTY on stdin and stdout **and** a random 4-letter
  code typed back by the person at the keyboard.
- Both commands refuse to run when any Hermes agent marker is present in the environment
  (`HERMES_SESSION_PLATFORM`, `HERMES_SESSION_ID`, `HERMES_SESSION_KEY`, `HERMES_SESSION_CHAT_ID`,
  `HERMES_INTERACTIVE`, `HERMES_EXEC_ASK`, `HERMES_GATEWAY_SESSION`, `HERMES_SINGLE_QUERY_SESSION`,
  `HERMES_CRON_SESSION`, `HERMES_KANBAN_TASK`). Hermes's chat CLI, TUI and gateway export these and
  their terminal/PTY children inherit them, so the agent cannot arm or pin by running the command
  through its own terminal tool.
- The model-facing tool has no `arm`/`trust` action. While unarmed, the tool is hidden from the
  model (`check_fn`). Arm and trust records are HMAC-signed; a tampered or expired record disarms.
- An arm window also ends after `max_actions_per_arm` actions (default 120), on `disarm`/`revoke`,
  or as soon as the pinned device no longer matches.

**Only the owner can drive it, one step per message.**
- **Local CLI:** only the classic interactive `hermes` chat on a TTY, in a process that is not a
  gateway (`allow_local_cli`, default true).
- **Telegram:** only when `owner_telegram_id` is set **and** the sender (`actor` and `user` id) is
  that id **and** the chat is the private DM with that id. Groups, channels and other users are
  refused before any ADB call. **Empty by default, which means Telegram can never drive the
  device.**
- Every other platform (Discord, WhatsApp, Slack, API server, Desktop/TUI, …) is refused because the
  plugin cannot prove who the sender is. Cron jobs, kanban/background workers, subagents (sessions
  with a parent) and plugin session forks are refused.
- A `pre_llm_call` hook opens a fresh budget per user message: **1 gesture and up to 2 screenshots
  per message** by default (hard caps 3/3), with at least 0.4 s between gestures. A tool call that no
  user message opened (subagent, background) gets no budget.

**Only the visible, non-sensitive screen of the pinned device.**
- Locked or dark screen: refused. The plugin never unlocks or wakes the device.
- Sensitive foreground apps: Settings, permission/installer screens, SystemUI (notification shade),
  Play Store, messaging and email (WhatsApp, Telegram, SMS, Gmail, phone/contacts), banking, payment
  and wallets, password managers, gallery/files/camera, app lockers. Only `home`/`back` are allowed
  there, so the agent can leave. An unreadable window focus counts as sensitive.
- An active password/PIN input field blocks everything except `home`/`back`.
- A screenshot is discarded if the screen changed app or became sensitive while it was taken.
  Screenshots are never written to disk by the plugin.

**Narrow ADB surface.**
- Every ADB argv is checked against an allowlist (`validate_argv`) and run with `shell=False`. No
  free-form shell, no `am start`/intents, no install/uninstall, no push/pull, no settings or
  permission changes, no power key, no `adb tcpip`, no `adb pair`.
- `adb` itself must be a trusted binary: inside a `platform-tools` folder or a root-owned system
  bin directory, not group/world-writable.
- Device checks run on every call: physical USB serial (emulators such as `emulator-5554`,
  `ro.kernel.qemu=1`, `ip:port` and mDNS names are refused unless wireless mode is enabled for the
  pinned device), plus a fingerprint (brand, manufacturer, model, device, `ro.serialno`,
  `ro.build.fingerprint`) that must match the pin. Optional `denied_brands`/`allowed_brands` filters.

## Threat model

**Defends against:** a model that wanders, is confused, or is prompt-injected by on-screen
content or a message, in a session where Android Pilot is the only way it can reach the phone; other
Telegram users and group members; unattended runs (cron, background, subagents); switching or
spoofing the attached device; acting on lock screens, payment or messaging apps and password fields.

**Does not defend against:**
- **An agent with an unrestricted terminal tool on the same OS user.** It could run `adb` directly
  or edit the plugin's state files. That path is governed by Hermes's own command approvals, not by
  this plugin. Keep Hermes approvals on, and unplug the cable or turn off USB debugging when you are
  not using Android Pilot. This plugin is not a sandbox.
- Anyone who already controls your laptop account or the paired ADB keys.
- Sensitive apps the package-name list does not recognise. Use `allowed_packages` for a strict
  allowlist.
- Screenshots entering the model context. The plugin does not store them, but Hermes session history
  may keep tool results. Avoid screenshots of screens with private data.

## Case study: the author's own Hermes

Android Pilot was built for, and is used on, the Hermes profile that runs
[SantriOnline](https://santrionline.com), a one-person Islamic education business in Batu, Indonesia
(its web app is [app.santrionline.com](https://app.santrionline.com)). That Hermes works as a Telegram
assistant, coder and content producer; the owner drives the phone from his private DM with the bot.
The figures below come from the plugin's own `audit.jsonl` on that laptop (action types and result
codes only; no screenshots, typed text or chat content are published here).

**The setup**

| | |
|---|---|
| Host | WSL2 on a Windows laptop, Windows `adb.exe` |
| Device | one low-cost itel Android test phone, pinned over USB with `--wireless` |
| Denied | `denied_brands: samsung`, so no Samsung phone can be pinned or armed on that laptop |
| Channel | Telegram, owner's private DM only (`owner_telegram_id` set) |
| Period | first real-device sessions, 1–6 December 2026 (0.1.x) |

**What happened**

1. **The first pin was refused.** The phone was not yet visible on the USB link, so `trust` saw a
   network serial and refused it. Once the phone showed up over USB it was pinned.
2. **The first wireless arm failed closed.** The phone was pinned with `--wireless` and connected over
   Wi-Fi, but `allow_wireless` was still `false`. The first screenshot was refused
   (`device_mismatch`) and the arm window ended at once, as designed.
3. **A working USB session.** Across two 30-minute arm windows the agent took 21 screenshots and made
   6 taps, 4 swipes and one short text entry (12 characters), at most one gesture per owner message,
   all from the owner's DM.
4. **Sensitive screens were refused.** Twice a screenshot was refused because Android Settings was in
   front (`sensitive_screen`). The second time the agent pressed `home` (still allowed there), took a
   screenshot of the home screen and then disarmed itself.
5. **One step per message does not fit a whole-phone walkthrough.** When the owner asked the agent to
   go through every feature on the phone, that would have taken hundreds of messages, so the job moved
   to desktop Chrome with phone-size device emulation. 0.2.0 later added the owner opt-in
   `unlimited_per_turn`, which the author's laptop now runs with; arming, the owner-DM rule and the
   sensitive-screen checks still apply.

**Totals so far (audit log, 1–6 December 2026)**

- 5 arm windows: 3 ended at expiry or the action limit, 1 by the failed device check, 1 by the
  agent's own `disarm`.
- 34 completed actions (22 screenshots, 6 taps, 4 swipes, 1 key, 1 text) and 3 refused
  (2 `sensitive_screen`, 1 `device_mismatch`).
- Screen recording (`record_start`/`record_stop`, 0.2.x) has **not** been used on the real phone yet;
  it is covered only by the fake-ADB tests and an ffmpeg join of generated segments.

**Takeaways**

- The refusals were the useful part: a wrong transport, a missing setting and the Settings app each
  stopped the agent before it touched anything.
- Driving a phone one tap per message is slow on purpose. For long walkthroughs, use a desktop browser
  with device emulation and keep the phone for what only the phone can show.

## Requirements

- Hermes Agent `>= 0.21.5`, Python `>= 3.10`. Pillow is used to downscale screenshots when available
  (it ships with Hermes); otherwise the PNG is passed through.
- **Android SDK Platform-Tools** (`adb`) on the machine running Hermes. The plugin does not bundle it.
  - Official download: <https://developer.android.com/tools/releases/platform-tools>
  - Debian/Ubuntu `sudo apt install adb`, macOS `brew install android-platform-tools`,
    Windows `winget install Google.PlatformTools`
  - WSL: either use the Windows `adb.exe` (auto-detected at
    `/mnt/c/Users/*/AppData/Local/Android/Sdk/platform-tools/adb.exe`; USB works through the Windows
    driver), or Linux `adb` with the device forwarded via `usbipd-win`. Do not run two ADB servers
    for the same device.
- **A physical Android device** with Developer options → **USB debugging** on, connected by USB
  and with this computer's RSA key accepted (`adb devices -l` shows `device`, not `unauthorized`).
  Emulators are refused by design.

## Install

```bash
hermes plugins install Santrionlinecom/hermes-android-pilot
hermes plugins enable android-pilot
```

Or clone it yourself:

```bash
git clone https://github.com/Santrionlinecom/hermes-android-pilot ~/.hermes/plugins/android-pilot
hermes plugins enable android-pilot
```

A gateway that is already running picks the plugin up on its next restart (or when Hermes reloads
plugins).

## First use

Run these yourself in a normal terminal on the computer the phone is plugged into (not through the
agent, not from the Hermes chat):

```bash
hermes android-pilot discover                 # read-only: which adb, which devices are attached
hermes android-pilot trust --serial <SERIAL>  # verify the USB device and pin it (type the 4-letter code)
hermes android-pilot arm --minutes 10         # allow control for 1-30 minutes (type the code)
hermes android-pilot status                   # pin/arm state, no device access
hermes android-pilot disarm                   # stop now
hermes android-pilot revoke                   # disarm and forget the pinned device
```

`<SERIAL>` is the first column of `adb devices -l`. Only one device can be pinned; a new `trust`
replaces the old pin and disarms. Unlock the phone yourself, then ask the agent for one step at a
time, for example: *"Take a screenshot of my phone"*, then *"Tap the Chrome icon"*.

To drive it from Telegram as well, set your numeric Telegram user id and talk to your bot in its
private chat:

```yaml
plugins:
  entries:
    android-pilot:
      settings:
        owner_telegram_id: "123456789"
```

The tool appears to the model only while armed; after arming you may need to send a new message (or
start a new session) before the model sees it.

## Wireless ADB (Wi-Fi / Tailscale, opt-in)

Off by default. It needs **both** `allow_wireless: true` **and** a device that was pinned over USB
with `--wireless`. The pin stores (HMAC-signed) `ro.serialno`, model, `ro.build.fingerprint`,
brand, manufacturer and device; a wireless connection is accepted only if all of them match when
read back over that connection.

1. With USB plugged in: `hermes android-pilot trust --serial <SERIAL> --wireless`.
2. Set `plugins.entries.android-pilot.settings.allow_wireless: true`.
3. On the phone: Developer options → **Wireless debugging**, and pair the computer **yourself**
   (`adb pair IP:PORT` plus the pairing code shown on the phone). The plugin never pairs and never
   types pairing codes.
4. `hermes android-pilot connect` reads `adb mdns services`, keeps only the
   `_adb-tls-connect._tcp` service whose name contains the pinned `ro.serialno` and whose address is
   private, and runs `adb connect IP:PORT`. mDNS does not cross Tailscale, so there use
   `hermes android-pilot connect --address 100.x.y.z:PORT` (the port shown under Wireless debugging).
   A connected device that does not match the pin is disconnected at once.
5. `hermes android-pilot arm --minutes 10` as usual; the result shows `"transport": "wireless"`.

Transport rules: only `IPv4:PORT` in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or Tailscale
100.64.0.0/10. Public, loopback (emulator), link-local, IPv6 and mDNS names are refused before any
command is sent. `-s <serial>` is resolved again on every call; with several devices only the one
matching the pin is used, USB is preferred over wireless, and two wireless addresses claiming the
same identity are both refused.

> **Never expose an ADB port to the internet** (router port forwarding, public IPs, `adb tcpip` on
> public Wi-Fi). Anyone who can reach a paired ADB port fully controls the device. Use a trusted
> home network or Tailscale only, and turn Wireless debugging off when you are done. It also turns
> itself off after a reboot; re-enable it and run `connect` again (the port changes).

## Configuration

Settings live under `plugins.entries.android-pilot.settings` in `config.yaml`.

| Key | Default | Meaning |
|---|---|---|
| `owner_telegram_id` | `""` | Numeric Telegram user id allowed to drive the armed device from its private DM. Empty = Telegram disabled |
| `allow_local_cli` | `true` | Allow the interactive local `hermes` chat (TTY, not a gateway) |
| `max_ttl_minutes` | `30` | Upper bound for `arm --minutes` (hard cap 60) |
| `max_actions_per_arm` | `120` | Gestures + screenshots + recordings per arm window (1–5000) |
| `gestures_per_turn` | `1` | Gestures per user message (1–3) |
| `captures_per_turn` | `2` | Screenshots / `record_start` per user message (0–3) |
| `unlimited_per_turn` | `false` | Owner opt-in: drop the per-message gesture/screenshot budget so one request can be carried out end to end. Arming, owner DM, TTL, `max_actions_per_arm`, sensitive-screen and text rules all still apply; a user message must still open the turn (subagents/background get nothing) |
| `adb_path` | `""` | Absolute path to a trusted `adb`/`adb.exe`. Empty = `adb` on `PATH`, then the Windows SDK path under `/mnt/c` |
| `extra_denied_packages` | `""` | Comma-separated extra package names (or substrings) treated as sensitive |
| `allowed_packages` | `""` | Optional strict allowlist; when set, only these packages and the launcher are usable |
| `denied_brands` | `""` | Comma-separated brands/manufacturers that can never be pinned or armed, e.g. `samsung` |
| `allowed_brands` | `""` | Optional brand allowlist (prefix match). Empty = any physical device |
| `allow_wireless` | `false` | Allow the pinned device over private Wi-Fi/Tailscale ADB (see above) |

## State files

`$HERMES_HOME/android-pilot/` (directory 0700, files 0600):

- `trusted.json`: the pinned device (USB serial, fingerprint, wireless opt-in), HMAC-signed.
- `arm.json`: arm expiry and action count, HMAC-signed; deleted on expiry, disarm, revoke or device
  mismatch.
- `recordings/`: mp4 files from `record_stop` (directory 0700, files 0600). Delete them when done.
- `audit.jsonl`: action type and outcome. Typed text and images are never logged, only text length.
- `.hmac_key`: the signing key.

No network calls other than ADB to the pinned device, no telemetry, no credentials stored.

## Known limitations

- **Limited real-device testing.** The test suite drives the real `register()` and handler with a
  fake ADB runner. Parsing of `dumpsys window/power/input_method` output was tested against sample
  text; some vendor ROMs may format it differently, which errs on the strict side (actions refused
  as "sensitive"). Wireless mode has only been tested with simulated ADB output.
- Sensitive apps are matched by package name; an unexpected package name can slip through. Use
  `allowed_packages` for a strict mode.
- On Windows `adb.exe devices -l` does not print `usb:`; USB is inferred from the serial format
  (network and emulator transports always use `ip:port`, mDNS or `emulator-*`, which are refused).
- If Windows ADB lists only an mDNS name instead of `IP:PORT`, the device is refused; run
  `hermes android-pilot connect` to attach it as `IP:PORT`.
- Gateway process detection uses the public `gateway.status.get_running_pid(cleanup_stale=False)`
  API without cleaning up status files. If the API cannot be imported or called, the local-CLI path
  is denied, not opened; a gateway without a bound sender is also denied.
- Platforms: developed and tested on Linux (WSL2 with Windows `adb.exe`). macOS should work with
  Homebrew `adb`; native Windows is untested.

## Development and tests

```bash
git clone https://github.com/Santrionlinecom/hermes-android-pilot
cd hermes-android-pilot
PYTHONPATH=/path/to/hermes-agent /path/to/hermes-agent/venv/bin/pytest -q -p no:cacheprovider
T=$(mktemp -d)   # throwaway HERMES_HOME
HERMES_HOME=$T hermes plugins validate .
```

The tests need a Hermes Agent checkout on `PYTHONPATH` (for `gateway.session_context`) and Pillow.
No phone is needed.

## Ringkasan (Bahasa Indonesia)

Android Pilot mengendalikan layar satu HP Android fisik yang sudah Anda pin lewat USB (opsional lewat
Wi-Fi/Tailscale privat), satu langkah per pesan. Bawaannya tidak aktif: Anda sendiri yang
`trust` dan `arm` dari terminal laptop (perlu TTY dan kode 4 huruf), dengan batas waktu pendek.
Agen tidak bisa meng-arm dirinya sendiri. Telegram mati sampai `owner_telegram_id` diisi, dan hanya
DM pemilik yang diterima. Layar terkunci, aplikasi bank/pesan/pengaturan dan kolom password ditolak.
Tidak ada shell, intent, atau akses file.

## License

MIT © 2026 Yogik Pratama Aprilian. See [LICENSE](LICENSE).
