# Changelog

## 0.2.2 — 2026-12-10

- Test harness only, no plugin behaviour change: `tests/conftest.py` adds the Hermes Agent
  checkout (`$HERMES_AGENT_DIR`, the directory holding the importable `gateway` package, or
  `~/.hermes/hermes-agent`) to `sys.path`. On newer Hermes installs `gateway.status` imports
  top-level modules such as `hermes_dir_acl` that the venv does not expose, so 5 identity tests
  failed with `ModuleNotFoundError` unless `PYTHONPATH` pointed at the checkout. 177 tests pass
  without `PYTHONPATH`.

## 0.2.1 — 2026-12-06

- Recordings up to 900 s: chained 180 s `screenrecord` segments (Android's per-run limit) joined
  with `ffmpeg -c copy`; adaptive bit rate (2 Mbit/s down to 400 kbit/s) keeps the file under
  ~45 MB for Telegram.
- A recorder thread checks the foreground every 3 s; a sensitive/locked screen opened by anyone
  discards the whole recording (deleted from the device, never copied).
- Allowlist: `screenrecord --time-limit 1..180 --bit-rate 300000..2000000` on the random path only.
- 5 new tests (177 total); real ffmpeg join verified on two generated segments.

## 0.2.0 — 2026-12-06

- New `record_start` (`seconds` 1–180) / `record_stop` actions: device `screenrecord` at 2 Mbit/s runs
  in the background while other actions continue; `record_stop` copies the mp4 to
  `$HERMES_HOME/android-pilot/recordings/` (0600), deletes it from the device and returns
  `MEDIA:<path>`. Remote file names are random and allowlisted (`/sdcard/Download/.hermes-ap-<16 hex>.mp4`);
  only `screenrecord`, `pkill -INT -x screenrecord`, `exec-out cat` and `rm -f` of that exact path are
  added to the argv allowlist.
- A recording is stopped and discarded (deleted, never copied) when a gesture lands on a sensitive or
  locked screen, and on `disarm`. The tool stays visible after the arm window ends while a recording
  is pending, so `record_stop` can still collect it.
- New owner opt-in setting `unlimited_per_turn` (default `false`) drops the per-message
  gesture/screenshot budget; every other gate is unchanged. `max_actions_per_arm` upper bound raised
  from 1000 to 5000.
- 17 new tests (172 total).

## 0.1.2 — 2026-11-30

- Compatibility: replace the private session-context latch with the public
  `gateway.status.get_running_pid(cleanup_stale=False)` API for gateway process detection
  (catalog rule 9). No stale status-file cleanup; import/call failures still deny the local CLI.
- All other identity, owner, TTY, arming and device safety checks remain unchanged.
- Regression coverage for the current gateway PID, another PID, no gateway, and API import/call
  failures, including explicit checks that stale cleanup is disabled.

## 0.1.1 — 2026-11-30

First public release.

- Safety: `hermes android-pilot trust/arm/connect` also refuse when Hermes agent markers
  (`HERMES_INTERACTIVE`, `HERMES_EXEC_ASK`, `HERMES_SESSION_ID`, `HERMES_SESSION_KEY`,
  `HERMES_GATEWAY_SESSION`, `HERMES_SINGLE_QUERY_SESSION`) are set, so an agent cannot arm or pin
  the device by running the command through its terminal tool.
- Defaults: `owner_telegram_id` is now empty (Telegram cannot drive the device until the owner sets
  an id) and `denied_brands` is now empty. Set them explicitly in
  `plugins.entries.android-pilot.settings` if you relied on the old defaults.
- Tests for the empty-owner deny path and the new operator-command refusals (151 tests).
- README rewritten in English with a safety and threat model; MIT `LICENSE` added.

## 0.1.0

- Initial private prototype: owner-armed, one-step control of one pinned physical Android device
  over USB ADB, optional pinned wireless ADB over private Wi-Fi/Tailscale.
