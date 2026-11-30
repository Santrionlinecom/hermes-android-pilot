"""`hermes android-pilot ...` operator commands (local terminal only)."""

from __future__ import annotations

import json

from . import core


def setup(parser) -> None:
    sub = parser.add_subparsers(dest="pilot_cmd")
    sub.add_parser("discover", help="Read-only: trusted adb path, version and attached devices list")
    t = sub.add_parser("trust", help="Verify one physical USB Android device by serial and pin it (needs TTY + typed code)")
    t.add_argument("--serial", default="", help="USB serial (omit to re-verify the current pin over USB)")
    t.add_argument("--wireless", action="store_true",
                   help="Also allow THIS pinned device over private Wi-Fi/Tailscale ADB (needs settings.allow_wireless)")
    c = sub.add_parser("connect", help="adb connect the pinned, already-paired device over private Wi-Fi/Tailscale "
                                       "(needs TTY; never pairs)")
    c.add_argument("--address", default="", help="IP:PORT shown under Wireless debugging (required for Tailscale)")
    a = sub.add_parser("arm", help="Arm the pinned device for a short time (needs TTY + typed code)")
    a.add_argument("--minutes", type=int, default=10)
    sub.add_parser("disarm", help="Disarm now")
    sub.add_parser("revoke", help="Disarm and forget the pinned device")
    sub.add_parser("status", help="Show pin/arm status (no device access)")


def _adb():
    path, _ = core.discover_adb()
    return core.Adb(path) if path else None


def run(args) -> int:
    cmd = getattr(args, "pilot_cmd", None) or "status"
    if cmd == "status":
        out = core.op_status()
    elif cmd == "disarm":
        out = {"ok": True, "was_armed": core.disarm(reason="cli")}
    elif cmd == "revoke":
        out = {"ok": True, **core.revoke()}
    elif cmd == "discover":
        out = core.op_discover()
    elif cmd in {"trust", "arm", "connect"}:
        adb = _adb()
        if adb is None:
            _path, checked = core.discover_adb()
            out = {"ok": False, "error": core.ADB_NOT_FOUND, "candidates": checked}
        elif cmd == "trust":
            out = core.op_trust(args.serial or None, adb, wireless=bool(getattr(args, "wireless", False)))
        elif cmd == "connect":
            out = core.op_connect(adb, address=args.address or None)
        else:
            out = core.op_arm(args.minutes, adb)
    else:
        out = {"ok": False, "error": f"unknown command {cmd}"}
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out.get("ok", True) and not out.get("error") else 1
