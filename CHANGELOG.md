# Changelog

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
