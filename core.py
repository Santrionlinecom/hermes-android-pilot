"""Android Pilot (android-pilot) core: policy, pinned-device state, allowlisted ADB argv and the tool handler.

Everything that talks to the device goes through :class:`Adb`, which only ever runs argv lists built
here (``subprocess`` with ``shell=False``) and re-checks each argv against :func:`validate_argv`
before execution. No caller-supplied string reaches a shell except the validated text payload,
whose charset ([A-Za-z0-9 .,-]) contains no shell metacharacters.
"""

from __future__ import annotations

import base64
import glob
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

PLUGIN_ID = "android-pilot"
DEFAULTS: dict[str, Any] = {
    "owner_telegram_id": "",
    "allow_local_cli": True,
    "max_ttl_minutes": 30,
    "max_actions_per_arm": 120,
    "gestures_per_turn": 1,
    "captures_per_turn": 2,
    "unlimited_per_turn": False,
    "adb_path": "",
    "extra_denied_packages": "",
    "allowed_packages": "",
    "denied_brands": "",
    "allowed_brands": "",
    "allow_wireless": False,
}
SETTINGS: dict[str, Any] = dict(DEFAULTS)

HARD_MAX_TTL_MIN = 60
MIN_GESTURE_INTERVAL_S = 0.4
MAX_PNG_BYTES = 12 * 1024 * 1024
MAX_IMAGE_SIDE = 1280
HARD_MAX_ACTIONS = 5000
REC_MAX_SECONDS = 900          # total; recorded as chained device segments
REC_SEGMENT_SECONDS = 180      # Android's screenrecord hard limit per run
REC_TARGET_BYTES = 45_000_000  # stay under Telegram's 50 MB bot upload limit
REC_MIN_BITRATE, REC_MAX_BITRATE = 300_000, 2_000_000
REC_WATCH_INTERVAL_S = 3.0     # foreground check while recording


def rec_bitrate(seconds: int) -> int:
    bps = int(REC_TARGET_BYTES * 8 / max(1, seconds)) // 1000 * 1000
    return max(REC_MIN_BITRATE, min(REC_MAX_BITRATE, bps))


MAX_MP4_BYTES = 60 * 1024 * 1024
_REMOTE_RE = re.compile(r"^/sdcard/Download/\.hermes-ap-[0-9a-f]{16}\.mp4$")

# ---------------------------------------------------------------- settings / paths


def configure(getter: Callable[[str, Any], Any] | None) -> None:
    """Load plugin settings through ``ctx.get_config`` (falls back to defaults)."""
    SETTINGS.clear()
    SETTINGS.update(DEFAULTS)
    if getter is None:
        return
    for key, default in DEFAULTS.items():
        try:
            value = getter(key, default)
        except Exception:
            value = default
        if value is None:
            value = default
        SETTINGS[key] = value


def _int_setting(key: str, lo: int, hi: int) -> int:
    try:
        v = int(SETTINGS.get(key, DEFAULTS[key]))
    except Exception:
        v = int(DEFAULTS[key])
    return max(lo, min(hi, v))


def _bool_setting(key: str) -> bool:
    v = SETTINGS.get(key, DEFAULTS[key])
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in {"1", "true", "yes", "on"}


def _csv_setting(key: str) -> list[str]:
    raw = str(SETTINGS.get(key) or "")
    return [p.strip().lower() for p in raw.split(",") if p.strip()]


def hermes_home() -> Path:
    try:
        from hermes_constants import get_hermes_home
        return Path(get_hermes_home())
    except Exception:
        return Path(os.environ.get("HERMES_HOME") or Path.home() / ".hermes")


def state_dir() -> Path:
    d = hermes_home() / PLUGIN_ID
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _write_private(path: Path, data: str) -> None:
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data)
    os.replace(tmp, path)


def _read_json(path: Path) -> Optional[dict]:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def audit(event: str, **fields: Any) -> None:
    """Append one line to the private audit log (never text content, never images)."""
    try:
        rec = {"ts": int(time.time()), "event": event, **fields}
        path = state_dir() / "audit.jsonl"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
    except Exception:
        pass


# ---------------------------------------------------------------- signed records


def _key() -> bytes:
    path = state_dir() / ".hmac_key"
    if path.is_file() and not path.is_symlink():
        data = path.read_bytes()
        if len(data) >= 32:
            return data
    data = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return data


def _sign(rec: dict) -> dict:
    body = {k: v for k, v in rec.items() if k != "sig"}
    msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    body["sig"] = hmac.new(_key(), msg, hashlib.sha256).hexdigest()
    return body


def _verify(rec: Optional[dict]) -> Optional[dict]:
    if not isinstance(rec, dict) or not isinstance(rec.get("sig"), str):
        return None
    body = {k: v for k, v in rec.items() if k != "sig"}
    msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    good = hmac.new(_key(), msg, hashlib.sha256).hexdigest()
    return body if hmac.compare_digest(good, rec["sig"]) else None


def trusted_path() -> Path:
    return state_dir() / "trusted.json"


def arm_path() -> Path:
    return state_dir() / "arm.json"


def load_trusted() -> Optional[dict]:
    return _verify(_read_json(trusted_path()))


def save_trusted(rec: dict) -> None:
    _write_private(trusted_path(), json.dumps(_sign(rec), sort_keys=True))


def load_arm(now: float | None = None) -> Optional[dict]:
    """The valid, unexpired arm record, else None (an expired/tampered record is deleted)."""
    path = arm_path()
    raw = _read_json(path)
    if raw is None:
        return None
    rec = _verify(raw)
    now = time.time() if now is None else now
    trusted = load_trusted()
    if (rec is None or not trusted or rec.get("serial") != trusted.get("serial")
            or float(rec.get("expires_at", 0)) <= now
            or int(rec.get("actions_used", 0)) >= int(rec.get("max_actions", 0))):
        disarm(reason="invalid" if rec is None else "expired_or_used_up")
        return None
    return rec


def save_arm(rec: dict) -> None:
    _write_private(arm_path(), json.dumps(_sign(rec), sort_keys=True))


def disarm(reason: str = "manual") -> bool:
    path = arm_path()
    existed = path.exists() or path.is_symlink()
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    if existed:
        audit("disarm", reason=reason)
    return existed


def revoke() -> dict:
    was_armed = disarm(reason="revoke")
    had_trust = trusted_path().exists()
    try:
        trusted_path().unlink()
    except FileNotFoundError:
        pass
    audit("revoke", had_trust=had_trust)
    return {"disarmed": was_armed, "trust_removed": had_trust}


def is_armed() -> bool:
    try:
        return load_arm() is not None
    except Exception:
        return False


def tool_visible() -> bool:
    """Visible while armed, and also while a recording runs so record_stop can still collect it."""
    return is_armed() or bool(_REC)


# ---------------------------------------------------------------- ADB discovery + allowlisted argv


WINDOWS_SDK_ADB_GLOB = "/mnt/c/Users/*/AppData/Local/Android/Sdk/platform-tools/adb.exe"
SYSTEM_BIN_DIRS = {"/usr/bin", "/usr/local/bin", "/bin", "/opt/homebrew/bin"}
ADB_NOT_FOUND = (
    "ADB not found. Install Android SDK Platform-Tools on this laptop "
    "(https://developer.android.com/tools/releases/platform-tools, or: apt install adb | "
    "brew install android-platform-tools | winget install Google.PlatformTools), check with "
    "`adb version`, or set plugins.entries.android-pilot.settings.adb_path to the absolute path of adb/adb.exe.")


def _which_adb() -> Optional[str]:
    return shutil.which("adb")


def _adb_candidates() -> list[dict]:
    """Order: settings.adb_path (only that, if set) -> `adb` on PATH -> Windows SDK adb.exe via /mnt/c.
    PATH entries are usually package-manager symlinks (apt, Homebrew), so they are resolved to the real
    file first; configured and SDK paths must not be symlinks at all."""
    configured = str(SETTINGS.get("adb_path") or "").strip()
    if configured:
        return [{"path": configured, "source": "adb_path"}]
    out: list[dict] = []
    which = _which_adb()
    if which:
        out.append({"path": os.path.realpath(which), "source": "PATH", "found_as": which})
    out += [{"path": g, "source": "windows_sdk"} for g in sorted(glob.glob(WINDOWS_SDK_ADB_GLOB))]
    return out


def check_adb_binary(path: str) -> tuple[bool, str]:
    p = Path(path)
    if not p.is_absolute():
        return False, "not an absolute path"
    if p.is_symlink():
        return False, "is a symlink"
    if not p.is_file():
        return False, "missing"
    if p.name not in {"adb", "adb.exe"}:
        return False, "unexpected file name"
    in_sdk = p.parent.name == "platform-tools"
    in_system_bin = str(p.parent) in SYSTEM_BIN_DIRS
    if not (in_sdk or in_system_bin):
        return False, "not inside an Android SDK platform-tools directory or a system bin directory"
    if os.name == "nt":
        if not _windows_trusted_dir(p):
            return False, "adb.exe outside the user profile or Program Files"
    elif not str(p).startswith("/mnt/"):
        st = p.stat()
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return False, "group/world writable"
        if in_system_bin and st.st_uid != 0:
            return False, "system bin adb not owned by root"
    return True, "ok"


def _windows_trusted_dir(p: Path) -> bool:
    """os.stat() reports a placeholder mode (0o666) on Windows, so the group/world-writable
    test cannot run there; on nt accept only an adb.exe under the profile or Program Files."""
    low = str(p).lower()
    return any((r := os.environ.get(v, "")) and low.startswith(r.lower())
               for v in ("LOCALAPPDATA", "USERPROFILE", "ProgramFiles", "ProgramFiles(x86)"))


def discover_adb() -> tuple[Optional[str], list[dict]]:
    checked = []
    for cand in _adb_candidates():
        ok, why = check_adb_binary(cand["path"])
        checked.append({**cand, "ok": ok, "detail": why})
        if ok:
            return cand["path"], checked
    return None, checked


SERIAL_RE = re.compile(r"^[A-Za-z0-9]{6,32}$")  # USB serials; rejects ip:port and emulator-NNNN
WIRELESS_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):([1-9][0-9]{0,4})$")  # IPv4:PORT only (no names, no IPv6)
# RFC1918 LAN ranges + Tailscale CGNAT. Loopback (emulators), link-local and public addresses are refused.
WIRELESS_NETS = tuple(ipaddress.ip_network(n) for n in
                      ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))
GETPROP_ALLOWED = {"ro.product.brand", "ro.product.manufacturer", "ro.product.model",
                   "ro.product.device", "ro.kernel.qemu", "ro.build.characteristics",
                   "ro.serialno", "ro.build.fingerprint"}
PIN_KEYS = ("ro.product.brand", "ro.product.manufacturer", "ro.product.model", "ro.product.device",
            "ro.serialno", "ro.build.fingerprint")
WIRELESS_REQUIRED_KEYS = ("ro.serialno", "ro.product.model", "ro.build.fingerprint")
KEYCODES = {"home": "KEYCODE_HOME", "back": "KEYCODE_BACK", "recents": "KEYCODE_APP_SWITCH"}
DUMPSYS_ALLOWED = {"window", "power", "input_method"}
TEXT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,\-]{0,63}$")
_INT_RE = re.compile(r"^(0|[1-9][0-9]{0,4})$")


def wireless_address_ok(addr: str) -> tuple[bool, str]:
    """``IPv4:PORT`` inside a private LAN range or Tailscale 100.64.0.0/10; everything else is refused."""
    m = WIRELESS_RE.match(addr or "")
    if not m:
        return False, "not an IPv4:PORT wireless serial"
    try:
        ip = ipaddress.IPv4Address(m.group(1))  # strict: rejects leading zeros / out-of-range octets
    except ValueError:
        return False, "invalid IPv4 address"
    port = int(m.group(2))
    if not 1 <= port <= 65535:
        return False, "invalid port"
    if not any(ip in net for net in WIRELESS_NETS):
        return False, "address is not in a private LAN range or Tailscale 100.64.0.0/10 (public/loopback refused)"
    return True, "ok"


def is_usb_serial(serial: str) -> bool:
    return bool(SERIAL_RE.match(serial or "")) and not (serial or "").lower().startswith("emulator")


def _wireless_target_ok(addr: str) -> bool:
    # Wireless argv is only executable while allow_wireless is on (the per-device pin is checked by callers).
    return _bool_setting("allow_wireless") and wireless_address_ok(addr)[0]


def _target_ok(serial: str) -> bool:
    return is_usb_serial(serial) or _wireless_target_ok(serial)


def validate_argv(argv: list[str]) -> bool:
    """Defense in depth: the ONLY argv shapes the runner will execute. ``pair`` / ``tcpip`` never pass."""
    if argv == ["version"] or argv == ["devices", "-l"] or argv == ["mdns", "services"]:
        return True
    if len(argv) == 2 and argv[0] in {"connect", "disconnect"}:
        return _wireless_target_ok(argv[1])
    if len(argv) < 3 or argv[0] != "-s" or not _target_ok(argv[1]):
        return False
    rest = argv[2:]
    if rest == ["get-state"] or rest == ["exec-out", "screencap", "-p"] or rest == ["shell", "wm", "size"]:
        return True
    if len(rest) == 3 and rest[:2] == ["shell", "getprop"] and rest[2] in GETPROP_ALLOWED:
        return True
    if len(rest) == 3 and rest[:2] == ["shell", "dumpsys"] and rest[2] in DUMPSYS_ALLOWED:
        return True
    if rest == ["shell", "pkill", "-INT", "-x", "screenrecord"]:
        return True
    if len(rest) == 3 and rest[:2] == ["exec-out", "cat"] and _REMOTE_RE.match(rest[2]):
        return True
    if len(rest) == 4 and rest[:3] == ["shell", "rm", "-f"] and _REMOTE_RE.match(rest[3]):
        return True
    if (len(rest) == 7 and rest[:3] == ["shell", "screenrecord", "--time-limit"] and _INT_RE.match(rest[3])
            and 1 <= int(rest[3]) <= REC_SEGMENT_SECONDS and rest[4] == "--bit-rate"
            and re.fullmatch(r"[1-9][0-9]{5,6}", rest[5])
            and REC_MIN_BITRATE <= int(rest[5]) <= REC_MAX_BITRATE and _REMOTE_RE.match(rest[6])):
        return True
    if rest[:2] != ["shell", "input"]:
        return False
    cmd = rest[2:]
    ints = lambda xs: all(_INT_RE.match(x) for x in xs)  # noqa: E731
    if len(cmd) == 3 and cmd[0] == "tap" and ints(cmd[1:]):
        return True
    if len(cmd) == 6 and cmd[0] == "swipe" and ints(cmd[1:]):
        return True
    if len(cmd) == 2 and cmd[0] == "keyevent" and cmd[1] in KEYCODES.values():
        return True
    if len(cmd) == 2 and cmd[0] == "text" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.,\-]*(%s[A-Za-z0-9.,\-]*)*", cmd[1]):
        return True
    return False


class AdbError(Exception):
    pass


class Adb:
    """Runs allowlisted adb argv. ``runner`` is injectable for tests (same signature as below)."""

    def __init__(self, path: str, runner: Callable[..., tuple[int, bytes, bytes]] | None = None,
                 spawner: Callable[[list[str]], Any] | None = None):
        self.path = path
        self.runner = runner or self._run
        self.spawner = spawner or self._spawn

    def _spawn(self, argv: list[str]) -> Any:
        return subprocess.Popen([self.path, *argv], shell=False, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def spawn(self, argv: list[str]) -> Any:
        """Start one allowlisted long-running adb command (only screenrecord) without waiting."""
        if not validate_argv(argv) or argv[2:4] != ["shell", "screenrecord"]:
            raise AdbError(f"argv refused by allowlist: {argv[:4]}")
        try:
            return self.spawner(argv)
        except OSError as exc:
            raise AdbError(f"adb could not start: {exc}") from exc

    def _run(self, argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        proc = subprocess.run([self.path, *argv], shell=False, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout, proc.stderr

    def call(self, argv: list[str], timeout: float = 12.0) -> bytes:
        if not validate_argv(argv):
            raise AdbError(f"argv refused by allowlist: {argv[:4]}")
        try:
            rc, out, err = self.runner(argv, timeout)
        except subprocess.TimeoutExpired as exc:
            raise AdbError("adb timed out") from exc
        except OSError as exc:
            raise AdbError(f"adb could not start: {exc}") from exc
        if rc != 0:
            raise AdbError(f"adb exit {rc}: {err.decode('utf-8', 'replace').strip()[:200]}")
        return out

    def text(self, argv: list[str], timeout: float = 12.0) -> str:
        return self.call(argv, timeout).decode("utf-8", "replace")

    # read-only helpers -----------------------------------------------------
    def version(self) -> str:
        lines = self.text(["version"]).strip().splitlines()
        return lines[0] if lines else ""

    def devices(self) -> list[dict]:
        rows = []
        for line in self.text(["devices", "-l"]).splitlines()[1:]:
            line = line.strip()
            if not line or line.startswith("*"):
                continue
            parts = line.split()
            info = {"serial": parts[0], "state": parts[1] if len(parts) > 1 else ""}
            for tok in parts[2:]:
                if ":" in tok:
                    k, v = tok.split(":", 1)
                    info[k] = v
            rows.append(info)
        return rows

    def mdns_services(self) -> list[dict]:
        """Host-side list of ``_adb-tls-connect._tcp`` services (pairing services are ignored)."""
        out = []
        for line in self.text(["mdns", "services"]).splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1].rstrip(".") == "_adb-tls-connect._tcp":
                out.append({"name": parts[0], "address": parts[2]})
        return out

    def connect(self, addr: str) -> str:
        return self.text(["connect", addr], timeout=15.0).strip()

    def disconnect(self, addr: str) -> str:
        return self.text(["disconnect", addr]).strip()

    def getprop(self, serial: str, prop: str) -> str:
        return self.text(["-s", serial, "shell", "getprop", prop]).strip()

    def dumpsys(self, serial: str, svc: str) -> str:
        return self.text(["-s", serial, "shell", "dumpsys", svc], timeout=15.0)

    def screen_size(self, serial: str) -> tuple[int, int]:
        out = self.text(["-s", serial, "shell", "wm", "size"])
        m = re.findall(r"(\d+)x(\d+)", out)
        if not m:
            raise AdbError("could not read screen size")
        w, h = m[-1]  # override size wins when present
        return int(w), int(h)


def usb_transport_ok(adb: "Adb", row: dict) -> bool:
    """Linux/macOS adb prints ``usb:<path>`` for USB transports. Windows adb.exe never does, so there the
    proof is the serial itself: network transports are always ``host:port`` or mDNS
    ``adb-<id>._adb-tls-connect._tcp`` and emulators ``emulator-NNNN`` - all rejected by SERIAL_RE."""
    serial = str(row.get("serial") or "")
    if not SERIAL_RE.match(serial) or serial.lower().startswith("emulator"):
        return False
    if "usb" in row:
        return True
    return str(adb.path).lower().endswith(".exe")


def device_fingerprint(adb: Adb, serial: str) -> dict:
    return {p: adb.getprop(serial, p) for p in
            ("ro.product.brand", "ro.product.manufacturer", "ro.product.model", "ro.product.device",
             "ro.kernel.qemu", "ro.build.characteristics", "ro.serialno", "ro.build.fingerprint")}


def _device_policy(fp: dict, expect: Optional[dict]) -> tuple[bool, str]:
    names = (fp["ro.product.brand"].strip().lower(), fp["ro.product.manufacturer"].strip().lower())
    for denied in _csv_setting("denied_brands"):
        if any(denied in n for n in names):
            return False, f"brand {denied!r} is refused (denied_brands)"
    allowed = _csv_setting("allowed_brands")
    if allowed and not any(n.startswith(a) for n in names for a in allowed if n):
        return False, "device brand is not in allowed_brands"
    if fp["ro.kernel.qemu"].strip() == "1" or "emulator" in fp["ro.build.characteristics"].lower():
        return False, "emulator refused"
    if expect:
        # Keys present in the pin must match exactly (older pins have no ro.serialno / ro.build.fingerprint).
        for k in PIN_KEYS:
            if k in expect and expect.get(k) != fp.get(k):
                return False, f"device fingerprint changed ({k})"
    return True, "ok"


def check_usb_device(adb: Adb, serial: str, expect: Optional[dict] = None) -> tuple[bool, str, dict]:
    """Serial must be ONE physical, USB-attached, non-emulator Android device. Brands listed in
    ``denied_brands`` (default: none) are refused; if ``allowed_brands`` is set, only those pass."""
    if not is_usb_serial(serial):
        return False, "serial is not a USB serial (network/emulator serials are refused)", {}
    rows = [r for r in adb.devices() if r.get("serial") == serial]
    if not rows:
        return False, "device not attached", {}
    row = rows[0]
    if row.get("state") != "device":
        return False, f"device state is {row.get('state')!r} (unauthorized/offline)", {}
    if not usb_transport_ok(adb, row):
        return False, "device is not on a USB transport", {}
    fp = device_fingerprint(adb, serial)
    ok, why = _device_policy(fp, expect)
    return ok, why, fp


def wireless_enabled(trusted: Optional[dict]) -> tuple[bool, str]:
    """Wireless needs BOTH the global setting and a per-device opt-in recorded over USB in the signed pin."""
    if not _bool_setting("allow_wireless"):
        return False, "allow_wireless is false"
    if not trusted or not trusted.get("wireless"):
        return False, "the pinned device was not opted in to wireless (hermes android-pilot trust --wireless over USB)"
    fp = trusted.get("fingerprint") or {}
    if not all(str(fp.get(k) or "").strip() for k in WIRELESS_REQUIRED_KEYS):
        return False, "pin lacks ro.serialno/model/build fingerprint; re-pin over USB with --wireless"
    return True, "ok"


def resolve_transport(adb: Adb, trusted: Optional[dict]) -> tuple[bool, str, str, dict]:
    """Resolve, at call time, the ONE adb serial (``-s``) that is the pinned device.

    USB: the pinned USB serial on a USB transport. Wireless (opt-in): an ``IP:PORT`` transport in a
    private/Tailscale range whose ro.serialno + model + build fingerprint (and brand/device) match the
    pin. Public, loopback and mDNS-name transports are never queried. USB wins when both are present;
    two different matching wireless transports are refused as ambiguous.
    Returns (ok, reason, serial, fingerprint)."""
    if not trusted or not trusted.get("serial"):
        return False, "no trusted device", "", {}
    expect = trusted.get("fingerprint") or {}
    rows = adb.devices()
    pinned = trusted["serial"]
    if any(r.get("serial") == pinned for r in rows):
        ok, why, fp = check_usb_device(adb, pinned, expect=expect)
        if ok:
            return True, "ok", pinned, fp
        usb_reason = why
    else:
        usb_reason = "device not attached"
    wireless_rows = [r for r in rows if WIRELESS_RE.match(str(r.get("serial") or ""))]
    if not wireless_rows:
        return False, usb_reason, "", {}
    w_ok, w_why = wireless_enabled(trusted)
    if not w_ok:
        return False, f"{usb_reason}; wireless transport refused: {w_why}", "", {}
    matches: list[tuple[str, dict]] = []
    last = "no wireless transport matches the pinned device"
    for r in wireless_rows:
        serial = str(r["serial"])
        a_ok, a_why = wireless_address_ok(serial)
        if not a_ok:
            last = f"wireless transport refused: {a_why}"
            continue
        if r.get("state") != "device":
            last = f"wireless device state is {r.get('state')!r} (unauthorized/offline)"
            continue
        fp = device_fingerprint(adb, serial)
        ok, why = _device_policy(fp, expect)
        if ok:
            matches.append((serial, fp))
        else:
            last = f"wireless transport does not match the pin: {why}"
    if len(matches) == 1:
        return True, "ok", matches[0][0], matches[0][1]
    if len(matches) > 1:
        return False, "several wireless transports claim the pinned identity; refused (disconnect extras)", "", {}
    return False, last, "", {}


# ---------------------------------------------------------------- screen state + sensitivity policy

SENSITIVE_EXACT = {
    "com.android.settings", "com.android.permissioncontroller", "com.google.android.permissioncontroller",
    "com.android.packageinstaller", "com.google.android.packageinstaller", "com.android.systemui",
    "com.android.vending", "com.google.android.gms", "com.google.android.gsf", "com.android.phone",
    "com.android.server.telecom", "com.google.android.gm", "com.android.keychain",
    "com.android.documentsui", "com.android.providers.downloads.ui", "com.android.camera",
    "com.google.android.apps.photos", "com.android.chrome.settings",
}
SENSITIVE_SUBSTR = (
    "messag", "mms", "sms", "dialer", "contacts", "incallui", "telecom", "whatsapp", "telegram",
    "orca", "signal", "mail", "line.android", "wechat", "instagram", "facebook", "tiktok",
    "musically", "bank", "pay", "wallet", "dana.", "ovo", "gojek", "grab", "shopee", "tokopedia",
    "bukalapak", "jenius", "linkaja", "brimo", "livin", "authenticator", "password", "bitwarden",
    "lastpass", "keepass", "vault", "keyguard", "settings", "permission", "installer", "deviceadmin",
    "mdm", "fido", "credential", "crypto", "binance", "indodax", "gallery", "photos", "filemanager",
    "files", "camera", "security", "phonemaster", "applock", "account",
)
SENSITIVE_SEGMENTS = {"bca", "bri", "bni", "btn", "ocbc", "cimb", "dana", "ovo", "gopay", "mandiri"}
PASSWORD_VARIATIONS = {0x80, 0x90, 0xE0}  # TYPE_TEXT_VARIATION_(VISIBLE_|WEB_)PASSWORD
TEXT_DENY_WORDS = ("pass", "sandi", "pin", "otp", "cvv", "cvc", "token", "kode", "code", "rekening",
                   "login", "akun", "secret", "rahasia", "verif")


def package_is_sensitive(pkg: str) -> bool:
    pkg = (pkg or "").strip().lower()
    if not pkg:
        return True
    if pkg in SENSITIVE_EXACT:
        return True
    if any(s in pkg for s in SENSITIVE_SUBSTR):
        return True
    if set(re.split(r"[._]", pkg)) & SENSITIVE_SEGMENTS:
        return True
    if any(x and x in pkg for x in _csv_setting("extra_denied_packages")):
        return True
    allow = _csv_setting("allowed_packages")
    if allow and pkg not in allow and "launcher" not in pkg:
        return True
    return False


_FOCUS_RE = re.compile(r"mCurrentFocus=Window\{[^}]*?\s([A-Za-z0-9_.]+)/")
_FOCUS_NAMED_RE = re.compile(r"mCurrentFocus=Window\{[^}]*?\s([A-Za-z0-9_]+)\}")
_FOCUSAPP_RE = re.compile(r"mFocusedApp=.*?\s([A-Za-z0-9_.]+)/")


def parse_window(dump: str) -> dict:
    focus = _FOCUS_RE.search(dump)
    named = _FOCUS_NAMED_RE.search(dump)
    app = _FOCUSAPP_RE.search(dump)
    locked_markers = ("mShowingLockscreen=true", "mDreamingLockscreen=true", "isKeyguardShowing=true",
                      "mKeyguardShowing=true", "isStatusBarKeyguard=true", "KeyguardShowing=true")
    pkg = focus.group(1) if focus else ""
    window_name = named.group(1) if (named and not focus) else ""
    locked = any(m in dump for m in locked_markers) or window_name.lower() == "keyguard"
    if window_name.lower() in {"notificationshade", "statusbar"}:
        pkg = "com.android.systemui"
    return {"focus_package": pkg, "focused_app": app.group(1) if app else "", "locked": bool(locked),
            "window_name": window_name}


def parse_power(dump: str) -> bool:
    if "mWakefulness=Awake" in dump:
        return True
    if re.search(r"Display Power: state=ON", dump):
        return True
    return False


def parse_ime(dump: str) -> dict:
    shown = "mInputShown=true" in dump
    password = False
    for m in re.finditer(r"inputType=0x([0-9a-fA-F]+)", dump):
        t = int(m.group(1), 16)
        cls, var = t & 0x0F, t & 0xFF0
        if (cls == 0x1 and var in PASSWORD_VARIATIONS) or (cls == 0x2 and var == 0x10):
            password = True
    return {"keyboard_shown": shown, "password_field": password and shown}


def read_screen_state(adb: Adb, serial: str) -> dict:
    win = parse_window(adb.dumpsys(serial, "window"))
    awake = parse_power(adb.dumpsys(serial, "power"))
    ime = parse_ime(adb.dumpsys(serial, "input_method"))
    # Only the focused WINDOW counts: with mCurrentFocus=null (e.g. during keyguard transitions) the
    # focused app behind it could look harmless, so an unknown focus is treated as sensitive.
    pkg = win["focus_package"]
    return {"awake": awake, "locked": win["locked"], "package": pkg, **ime,
            "sensitive": package_is_sensitive(pkg)}


def validate_text(text: Any) -> tuple[bool, str]:
    if not isinstance(text, str):
        return False, "text must be a string"
    if not TEXT_RE.match(text):
        return False, "text must be 1-64 chars of letters, digits, space, . , - and start with a letter/digit"
    if re.search(r"\d{4,}", text):
        return False, "runs of 4+ digits are refused (PIN/OTP/card/phone numbers)"
    low = text.lower()
    if any(w in low for w in TEXT_DENY_WORDS):
        return False, "text looks credential-related and is refused"
    return True, "ok"


# ---------------------------------------------------------------- caller identity + per-turn budget


def caller_identity() -> tuple[bool, str, str]:
    """(allowed, kind, reason). Fails closed whenever the sender cannot be proven."""
    try:
        # Public plugin API (docs: developer-guide/plugins/public-api.md): get_session_env.
        from gateway.session_context import get_session_env
    except Exception:
        return False, "unknown", "Hermes session context unavailable"
    try:
        # Public process-identity seam; never clean up gateway status files here.
        from gateway.status import get_running_pid
        in_gateway = get_running_pid(cleanup_stale=False) == os.getpid()
    except Exception:
        # Unknown process identity must not open the local-CLI path.
        in_gateway = True
    bound_session_env = get_session_env
    if os.environ.get("HERMES_KANBAN_TASK"):
        return False, "kanban", "background/kanban workers may not drive the phone"
    if get_session_env("HERMES_CRON_SESSION", "") == "1":
        return False, "cron", "cron jobs may not drive the phone"
    owner = str(SETTINGS.get("owner_telegram_id") or "").strip()
    platform = bound_session_env("HERMES_SESSION_PLATFORM").strip().lower()
    if platform:
        if platform != "telegram":
            return False, platform, "only the owner's private Telegram chat or the local CLI may drive the phone"
        actor = bound_session_env("HERMES_SESSION_ACTOR_ID").strip()
        user = bound_session_env("HERMES_SESSION_USER_ID").strip()
        chat = bound_session_env("HERMES_SESSION_CHAT_ID").strip()
        ctype = bound_session_env("HERMES_SESSION_CHAT_TYPE").strip().lower()
        if not owner or not owner.isdigit():
            return False, "telegram", "owner_telegram_id not configured"
        if actor != owner or user != owner:
            return False, "telegram", "sender is not the owner"
        if ctype != "dm" or chat != owner:
            return False, "telegram", "only the owner's private chat (DM) is allowed, not groups/channels"
        return True, "telegram_owner_dm", "ok"
    if in_gateway:
        return False, "gateway", "gateway context without a bound sender"
    for env in ("HERMES_SESSION_PLATFORM", "HERMES_PLATFORM"):
        val = os.environ.get(env, "").strip().lower()
        if val and val != "cli":
            return False, val, "non-CLI platform in environment"
    source = get_session_env("HERMES_SESSION_SOURCE", "").strip().lower()
    if source not in {"", "cli"}:
        return False, source, "only the classic interactive CLI is accepted locally"
    if not _bool_setting("allow_local_cli"):
        return False, "local_cli", "allow_local_cli is false"
    try:
        tty = sys.stdin is not None and sys.stdin.isatty()
    except Exception:
        tty = False
    if not tty:
        return False, "local_cli", "local use needs an interactive terminal (TTY)"
    return True, "local_cli", "ok"


_TURNS: dict[str, dict] = {}
_TURNS_LOCK = threading.Lock()
_LAST_GESTURE = {"t": 0.0}
_REC: dict[str, Any] = {}  # the one running screen recording: proc, serial, remote, started, seconds


def on_pre_llm_call(**kw: Any) -> None:
    """A new user message opens a fresh per-turn budget. Subagents (parent_session_id) get none."""
    sid = str(kw.get("session_id") or "")
    if not sid:
        return None
    with _TURNS_LOCK:
        if kw.get("parent_session_id"):
            _TURNS.pop(sid, None)
            return None
        _TURNS[sid] = {"turn_id": str(kw.get("turn_id") or ""), "gestures": 0, "captures": 0}
        if len(_TURNS) > 256:
            for k in list(_TURNS)[:-128]:
                _TURNS.pop(k, None)
    return None


def _take_budget(sid: str, kind: str) -> tuple[bool, str]:
    unlimited = _bool_setting("unlimited_per_turn")
    limit = _int_setting("gestures_per_turn", 1, 3) if kind == "gestures" else _int_setting("captures_per_turn", 0, 3)
    with _TURNS_LOCK:
        turn = _TURNS.get(sid)
        if turn is None:
            return False, "no user message opened this turn (subagent/background calls are refused)"
        if not unlimited and turn[kind] >= limit:
            return False, f"per-message limit reached ({limit} {kind}); ask the owner for the next step"
        turn[kind] += 1
    return True, "ok"


# ---------------------------------------------------------------- the tool

SCHEMA = {
    "name": "android_pilot",
    "description": (
        "Drive the visible screen of the owner's pinned Android device (USB, or opted-in private Wi-Fi/Tailscale ADB), "
        "Steps per user message are limited by the owner's settings (default one). "
        "Only works while the owner has armed it (hermes android-pilot arm) and only for the owner. "
        "Actions: status, screenshot, tap, long_press, swipe, scroll, key (home/back/recents), text "
        "(short plain text, never passwords/PIN/OTP), record_start (screen recording, seconds 1-900) / record_stop "
        "(returns a private mp4 path; send it to the owner as MEDIA:<path>), disarm. Coordinates are in device pixels "
        "(screenshot reports the device size). Refuses lock screen, settings/permissions, messaging, "
        "payment/bank, gallery/files, password fields. Open apps by tapping their icons."),
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "action": {"type": "string", "enum": ["status", "screenshot", "tap", "long_press", "swipe",
                                                  "scroll", "key", "text", "record_start", "record_stop",
                                                  "disarm"]},
            "seconds": {"type": "integer", "minimum": 1, "maximum": REC_MAX_SECONDS},
            "x": {"type": "integer", "minimum": 0}, "y": {"type": "integer", "minimum": 0},
            "x2": {"type": "integer", "minimum": 0}, "y2": {"type": "integer", "minimum": 0},
            "duration_ms": {"type": "integer", "minimum": 100, "maximum": 3000},
            "direction": {"type": "string", "enum": ["up", "down", "left", "right"]},
            "key": {"type": "string", "enum": ["home", "back", "recents"]},
            "text": {"type": "string", "maxLength": 64},
            "capture_after": {"type": "boolean", "description": "Take one screenshot after the step."},
        },
        "required": ["action"],
    },
}

ACTION_FIELDS = {
    "status": set(), "disarm": set(), "screenshot": set(),
    "tap": {"x", "y", "capture_after"},
    "long_press": {"x", "y", "duration_ms", "capture_after"},
    "swipe": {"x", "y", "x2", "y2", "duration_ms", "capture_after"},
    "scroll": {"direction", "capture_after"},
    "key": {"key", "capture_after"},
    "text": {"text", "capture_after"},
    "record_start": {"seconds"}, "record_stop": set(),
}
REQUIRED_FIELDS = {"tap": {"x", "y"}, "long_press": {"x", "y"}, "swipe": {"x", "y", "x2", "y2"},
                   "scroll": {"direction"}, "key": {"key"}, "text": {"text"},
                   "record_start": {"seconds"}}
GESTURES = {"tap", "long_press", "swipe", "scroll", "key", "text"}


def _res(ok: bool, action: str, code: str, **extra: Any) -> str:
    return json.dumps({"ok": ok, "action": action, "code": code, **extra}, ensure_ascii=False)


def validate_args(args: Any) -> tuple[bool, str, dict]:
    if not isinstance(args, dict):
        return False, "arguments must be an object", {}
    action = args.get("action")
    if action not in ACTION_FIELDS:
        return False, "unknown action", {}
    extra = set(args) - {"action"} - ACTION_FIELDS[action]
    if extra:
        return False, f"fields not allowed for {action}: {sorted(extra)}", {}
    missing = REQUIRED_FIELDS.get(action, set()) - set(args)
    if missing:
        return False, f"missing fields: {sorted(missing)}", {}
    clean = {"action": action}
    for f in ("x", "y", "x2", "y2", "duration_ms"):
        if f in args:
            v = args[f]
            if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 20000:
                return False, f"{f} must be a non-negative integer", {}
            clean[f] = v
    if "duration_ms" in clean and not (100 <= clean["duration_ms"] <= 3000):
        return False, "duration_ms must be 100..3000", {}
    if "capture_after" in args:
        if not isinstance(args["capture_after"], bool):
            return False, "capture_after must be boolean", {}
        clean["capture_after"] = args["capture_after"]
    if action == "key":
        if args.get("key") not in KEYCODES:
            return False, "key must be home, back or recents", {}
        clean["key"] = args["key"]
    if action == "scroll":
        if args.get("direction") not in {"up", "down", "left", "right"}:
            return False, "direction must be up/down/left/right", {}
        clean["direction"] = args["direction"]
    if action == "record_start":
        v = args.get("seconds")
        if isinstance(v, bool) or not isinstance(v, int) or not (1 <= v <= REC_MAX_SECONDS):
            return False, f"seconds must be an integer 1..{REC_MAX_SECONDS}", {}
        clean["seconds"] = v
    if action == "text":
        ok, why = validate_text(args.get("text"))
        if not ok:
            return False, why, {}
        clean["text"] = args["text"]
    return True, "ok", clean


def _build_gesture(a: dict, w: int, h: int) -> tuple[Optional[list[str]], str]:
    def inside(x: int, y: int) -> bool:
        return 0 <= x < w and 0 <= y < h
    act = a["action"]
    if act == "tap":
        if not inside(a["x"], a["y"]):
            return None, f"point outside screen {w}x{h}"
        return ["input", "tap", str(a["x"]), str(a["y"])], "ok"
    if act == "long_press":
        if not inside(a["x"], a["y"]):
            return None, f"point outside screen {w}x{h}"
        d = a.get("duration_ms", 800)
        if d < 500 or d > 2000:
            return None, "long_press duration_ms must be 500..2000"
        return ["input", "swipe", str(a["x"]), str(a["y"]), str(a["x"]), str(a["y"]), str(d)], "ok"
    if act == "swipe":
        if not inside(a["x"], a["y"]) or not inside(a["x2"], a["y2"]):
            return None, f"point outside screen {w}x{h}"
        d = a.get("duration_ms", 300)
        return ["input", "swipe", str(a["x"]), str(a["y"]), str(a["x2"]), str(a["y2"]), str(d)], "ok"
    if act == "scroll":
        cx, cy = w // 2, h // 2
        dy, dx = int(h * 0.30), int(w * 0.30)
        # "down" = reveal content below = finger moves up.
        pts = {"down": (cx, cy + dy, cx, cy - dy), "up": (cx, cy - dy, cx, cy + dy),
               "right": (cx + dx, cy, cx - dx, cy), "left": (cx - dx, cy, cx + dx, cy)}[a["direction"]]
        return ["input", "swipe", *map(str, pts), "350"], "ok"
    if act == "key":
        return ["input", "keyevent", KEYCODES[a["key"]]], "ok"
    if act == "text":
        return ["input", "text", a["text"].replace(" ", "%s")], "ok"
    return None, "not a gesture"


def _png_size(data: bytes) -> tuple[int, int]:
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise AdbError("screencap did not return a PNG")
    return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")


def _shrink(data: bytes) -> tuple[bytes, str, float]:
    """Downscale in memory (never written to disk). Returns (bytes, mime, scale)."""
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(data))
        w, h = img.size
        scale = min(1.0, MAX_IMAGE_SIDE / float(max(w, h)))
        if scale < 1.0:
            img = img.convert("RGB").resize((int(w * scale), int(h * scale)))
            buf = io.BytesIO()
            img.save(buf, "JPEG", quality=80)
            return buf.getvalue(), "image/jpeg", scale
    except Exception:
        pass
    return data, "image/png", 1.0


def concat_mp4(parts: list[bytes]) -> bytes:
    """Join mp4 segments with ffmpeg stream copy (no re-encode). One part is returned as is."""
    if len(parts) == 1:
        return parts[0]
    ff = shutil.which("ffmpeg")
    if not ff:
        raise AdbError("ffmpeg is needed to join recording segments")
    import tempfile
    with tempfile.TemporaryDirectory(prefix="ap-rec-") as tmp:
        t = Path(tmp)
        lst = []
        for i, data in enumerate(parts):
            f = t / f"p{i:03d}.mp4"
            f.write_bytes(data)
            lst.append(f"file '{f.name}'")
        (t / "list.txt").write_text("\n".join(lst) + "\n", encoding="utf-8")
        out = t / "out.mp4"
        proc = subprocess.run([ff, "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", "list.txt",
                               "-c", "copy", "-movflags", "+faststart", out.name], cwd=tmp, shell=False,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=300, check=False)
        if proc.returncode != 0 or not out.exists():
            raise AdbError("ffmpeg could not join recording segments")
        return out.read_bytes()


class Handler:
    """The ``android_pilot`` tool. ``adb_factory`` / ``identity`` are injectable for tests."""

    def __init__(self, adb_factory: Callable[[], Optional[Adb]] | None = None,
                 identity: Callable[[], tuple[bool, str, str]] | None = None,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
                 thread_starter: Callable[[Callable[[], None]], Any] | None = None):
        self.adb_factory = adb_factory or self._default_adb
        self.thread_starter = thread_starter or (
            lambda fn: threading.Thread(target=fn, name="android-pilot-rec", daemon=True).start())
        self.identity = identity or caller_identity
        self.clock = clock
        self.sleep = sleep
        self.lock = threading.Lock()

    @staticmethod
    def _default_adb() -> Optional[Adb]:
        path, _ = discover_adb()
        return Adb(path) if path else None

    def __call__(self, args: dict, **kw: Any) -> Any:
        action = str((args or {}).get("action") or "") if isinstance(args, dict) else ""
        try:
            with self.lock:
                return self._handle(args, kw)
        except AdbError as exc:
            audit("action", action=action, ok=False, code="adb_error")
            return _res(False, action, "adb_error", error=str(exc))
        except Exception as exc:  # never raise into the agent loop
            audit("action", action=action, ok=False, code="internal_error")
            return _res(False, action, "internal_error", error=type(exc).__name__)

    def _handle(self, args: dict, kw: dict) -> Any:
        ok, why, a = validate_args(args)
        action = a.get("action") or (args.get("action") if isinstance(args, dict) else "") or ""
        if not ok:
            return _res(False, str(action), "invalid_args", error=why)
        allowed, kind, reason = self.identity()
        if not allowed:
            audit("denied", action=action, who=kind, reason=reason)
            return _res(False, action, "denied_identity", error=reason)
        if kw.get("turn_origin"):
            return _res(False, action, "denied_context", error="plugin session forks may not drive the phone")
        if action == "disarm":
            existed = disarm(reason=f"tool:{kind}")
            extra = {}
            if _REC:
                self._rec_discard(self.adb_factory(), "disarm")
                extra["recording"] = "discarded"
            return _res(True, action, "disarmed", was_armed=existed, **extra)
        if action == "record_stop":
            sid = str(kw.get("session_id") or "")
            with _TURNS_LOCK:
                opened = sid in _TURNS
            if not opened:
                return _res(False, action, "step_limit", error="no user message opened this turn")
            if not _REC:
                return _res(False, action, "not_recording", error="no screen recording is running")
            return self._rec_stop(self.adb_factory(), kind)
        arm = load_arm(self.clock())
        if action == "status":
            if not arm:
                return _res(True, action, "not_armed", armed=False,
                            hint="Owner arms from the local terminal: hermes android-pilot arm --minutes 10")
            return _res(True, action, "armed", armed=True, model=arm.get("model"),
                        expires_in_s=int(arm["expires_at"] - self.clock()),
                        actions_left=int(arm["max_actions"]) - int(arm.get("actions_used", 0)),
                        screen=[arm.get("width"), arm.get("height")])
        if not arm:
            return _res(False, action, "not_armed", error="phone control is not armed")
        sid = str(kw.get("session_id") or "")
        if action == "record_start" and _REC:
            return _res(False, action, "already_recording", error="a screen recording is already running")
        kind_budget = "gestures" if action in GESTURES else "captures"
        ok, why = _take_budget(sid, kind_budget)
        if not ok:
            return _res(False, action, "step_limit", error=why)
        adb = self.adb_factory()
        if adb is None:
            return _res(False, action, "adb_missing", error=ADB_NOT_FOUND)
        ok, why, serial, _fp = resolve_transport(adb, load_trusted())  # -s resolved per call
        if not ok:
            disarm(reason=f"device_check_failed:{why}")
            audit("action", action=action, ok=False, code="device_mismatch", who=kind)
            return _res(False, action, "device_mismatch", error=why + " (disarmed)")
        state = read_screen_state(adb, serial)
        if not state["awake"]:
            return _res(False, action, "screen_off", error="screen is off; the owner must wake it by hand")
        if state["locked"]:
            return _res(False, action, "locked", error="phone is locked; unlocking is never done by this tool")
        escape = action == "key" and a["key"] in {"home", "back"}
        if (state["sensitive"] or state["password_field"]) and not escape:
            audit("action", action=action, ok=False, code="sensitive_screen", who=kind, package=state["package"])
            return _res(False, action, "sensitive_screen", package=state["package"],
                        error="foreground is a sensitive app or a password field; only home/back are allowed")
        result: dict[str, Any] = {}
        if action in GESTURES:
            now = self.clock()
            wait = MIN_GESTURE_INTERVAL_S - (now - _LAST_GESTURE["t"])
            if wait > 0:
                self.sleep(wait)
            argv, why = _build_gesture(a, int(arm["width"]), int(arm["height"]))
            if argv is None:
                return _res(False, action, "invalid_args", error=why)
            adb.call(["-s", serial, "shell", *argv])
            _LAST_GESTURE["t"] = self.clock()
            self._count(arm)
            after = read_screen_state(adb, serial)
            result["foreground_after"] = after["package"]
            if after["sensitive"] or after["password_field"] or after["locked"]:
                result["warning"] = ("the screen is now sensitive/locked; further steps are blocked "
                                     "except home/back")
                if _REC:
                    self._rec_discard(adb, "sensitive_screen")
                    result["recording"] = "discarded"
            audit("action", action=action, ok=True, code="done", who=kind,
                  transport="usb" if is_usb_serial(serial) else "wireless",
                  text_len=len(a.get("text", "")) if action == "text" else None)
            if not a.get("capture_after"):
                return _res(True, action, "done", **result)
            ok, why = _take_budget(sid, "captures")
            if not ok or result.get("warning"):
                return _res(True, action, "done", capture="skipped",
                            capture_reason=why if not ok else "sensitive", **result)
            arm = load_arm(self.clock())
            if not arm:
                return _res(True, action, "done", capture="skipped", capture_reason="arm expired", **result)
            state = after
        if action == "record_start":
            return self._rec_start(adb, serial, arm, a["seconds"], kind)
        return self._capture(adb, serial, arm, action, state, result, kind)

    # ---------------------------------------------------------------- screen recording
    # One recording at a time. A daemon thread chains <=180 s screenrecord segments on the device and
    # checks the foreground every few seconds; a sensitive/locked screen discards the whole recording.

    def _rec_start(self, adb: Adb, serial: str, arm: dict, seconds: int, kind: str) -> str:
        bitrate = rec_bitrate(seconds)
        _REC.update({"serial": serial, "seconds": seconds, "bitrate": bitrate, "started": self.clock(),
                     "segments": [], "proc": None, "discard": "", "stop": threading.Event(),
                     "done": threading.Event(), "adb": adb})
        self._count(arm)
        audit("record", ok=True, code="started", who=kind, seconds=seconds, bitrate=bitrate)
        self.thread_starter(self._rec_loop)
        return _res(True, "record_start", "recording", seconds=seconds, bitrate=bitrate,
                    hint="Keep driving the phone; call record_stop to get the mp4 (it also ends by itself).")

    def _rec_loop(self) -> None:
        r = _REC
        adb, serial, stop = r["adb"], r["serial"], r["stop"]
        try:
            while not stop.is_set():
                remaining = r["seconds"] - (self.clock() - r["started"])
                if remaining < 1:
                    break
                seg = int(min(REC_SEGMENT_SECONDS, max(1, round(remaining))))
                remote = f"/sdcard/Download/.hermes-ap-{secrets.token_hex(8)}.mp4"
                r["segments"].append(remote)
                r["proc"] = adb.spawn(["-s", serial, "shell", "screenrecord", "--time-limit", str(seg),
                                       "--bit-rate", str(r["bitrate"]), remote])
                last = self.clock()
                while r["proc"].poll() is None:
                    if stop.is_set():
                        break
                    if self.clock() - last >= REC_WATCH_INTERVAL_S:
                        last = self.clock()
                        try:
                            st = read_screen_state(adb, serial)
                        except AdbError:
                            st = {"locked": False, "sensitive": False, "password_field": False}
                        if st["locked"] or st["sensitive"] or st["password_field"]:
                            r["discard"] = "sensitive_screen"
                            stop.set()
                            break
                    self.sleep(0.5)
                self._rec_end_proc(adb)
        except Exception:
            r["discard"] = r["discard"] or "recorder_error"
        finally:
            r["done"].set()

    def _rec_end_proc(self, adb: Optional[Adb]) -> None:
        proc, serial = _REC.get("proc"), _REC.get("serial")
        if proc is not None and proc.poll() is None and adb is not None:
            try:
                adb.call(["-s", serial, "shell", "pkill", "-INT", "-x", "screenrecord"])
            except AdbError:
                pass
            try:
                proc.wait(timeout=8)
            except Exception:
                proc.kill()
            self.sleep(1.0)  # let the device finish writing the mp4 trailer

    def _rec_join(self) -> None:
        _REC["stop"].set()
        _REC["done"].wait(timeout=REC_SEGMENT_SECONDS + 30)

    def _rec_remove_all(self, adb: Optional[Adb]) -> None:
        if adb is None:
            return
        for remote in list(_REC.get("segments") or []):
            try:
                adb.call(["-s", _REC["serial"], "shell", "rm", "-f", remote])
            except AdbError:
                pass

    def _rec_discard(self, adb: Optional[Adb], reason: str) -> None:
        try:
            _REC["discard"] = _REC.get("discard") or reason
            self._rec_join()
            self._rec_remove_all(adb or _REC.get("adb"))
        finally:
            _REC.clear()
            audit("record", ok=False, code="discarded", reason=reason)

    def _rec_stop(self, adb: Optional[Adb], kind: str) -> str:
        adb = adb or _REC.get("adb")
        try:
            self._rec_join()
            if _REC.get("discard"):
                reason = _REC["discard"]
                self._rec_remove_all(adb)
                audit("record", ok=False, code="discarded", reason=reason, who=kind)
                return _res(False, "record_stop", "discarded", reason=reason,
                            error="the recording showed a sensitive or locked screen and was deleted")
            if adb is None:
                return _res(False, "record_stop", "adb_missing", error=ADB_NOT_FOUND)
            parts = []
            for remote in _REC["segments"]:
                data = adb.call(["-s", _REC["serial"], "exec-out", "cat", remote], timeout=180.0)
                if len(data) >= 32 and data[4:8] == b"ftyp":
                    parts.append(data)
            self._rec_remove_all(adb)
            seconds = int(min(self.clock() - _REC["started"], _REC["seconds"]))
        finally:
            _REC.clear()
        if not parts:
            audit("record", ok=False, code="bad_file", who=kind)
            return _res(False, "record_stop", "bad_file", error="the device did not return a usable mp4")
        d = state_dir() / "recordings"
        d.mkdir(exist_ok=True)
        os.chmod(d, 0o700)
        path = d / time.strftime("rec-%Y%m%d-%H%M%S.mp4", time.localtime(self.clock()))
        if path.exists():
            path = path.with_name(path.stem + f"-{secrets.token_hex(2)}.mp4")
        data = concat_mp4(parts)
        if len(data) > MAX_MP4_BYTES:
            return _res(False, "record_stop", "bad_file", error="recording too large")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        audit("record", ok=True, code="saved", who=kind, bytes=len(data), segments=len(parts))
        return _res(True, "record_stop", "saved", path=str(path), bytes=len(data), seconds=seconds,
                    segments=len(parts), media=f"MEDIA:{path}")

    def _count(self, arm: dict) -> None:
        fresh = load_arm(self.clock())
        if fresh:
            fresh["actions_used"] = int(fresh.get("actions_used", 0)) + 1
            save_arm(fresh)

    def _capture(self, adb: Adb, serial: str, arm: dict, action: str, before: dict,
                 result: dict, kind: str) -> Any:
        data = adb.call(["-s", serial, "exec-out", "screencap", "-p"], timeout=20.0)
        if len(data) > MAX_PNG_BYTES:
            raise AdbError("screenshot too large")
        w, h = _png_size(data)
        self._count(arm)
        post = read_screen_state(adb, serial)
        if post["locked"] or post["sensitive"] or post["password_field"] or post["package"] != before["package"]:
            del data
            audit("capture", ok=False, code="discarded", who=kind)
            return _res(True if action in GESTURES else False, action,
                        "done" if action in GESTURES else "sensitive_screen",
                        capture="discarded", capture_reason="screen changed or became sensitive", **result)
        img, mime, scale = _shrink(data)
        summary = (f"Android screen {w}x{h} px, foreground {post['package'] or '?'}; image scale {scale:.3f} "
                   f"(divide image coordinates by the scale for tap x/y). Private: not saved, not forwarded.")
        audit("capture", ok=True, code="done", who=kind)
        payload = {"ok": True, "action": action, "code": "done", "screen": [w, h], "scale": scale, **result}
        return {
            "_multimodal": True,
            "content": [{"type": "text", "text": json.dumps(payload) + "\n" + summary},
                        {"type": "image_url",
                         "image_url": {"url": f"data:{mime};base64,{base64.b64encode(img).decode()}"}}],
            "text_summary": summary,
        }


# ---------------------------------------------------------------- operator (CLI) side


OPERATOR_REFUSE_ENV = ("HERMES_SESSION_PLATFORM", "HERMES_SESSION_CHAT_ID", "HERMES_SESSION_ID", "HERMES_SESSION_KEY",
                       "HERMES_KANBAN_TASK", "HERMES_CRON_SESSION", "HERMES_INTERACTIVE", "HERMES_EXEC_ASK",
                       "HERMES_GATEWAY_SESSION", "HERMES_SINGLE_QUERY_SESSION")


def _require_operator_tty(input_fn=input) -> Optional[str]:
    """Return an error string unless this is the owner at a local interactive terminal."""
    # Markers a Hermes agent process (interactive chat, TUI, gateway, cron, kanban, -q runs) exports and its
    # terminal/PTY children inherit. A human's own shell has none of them, so an agent cannot arm or pin by
    # running `hermes android-pilot ...` through its terminal tool.
    for env in OPERATOR_REFUSE_ENV:
        if os.environ.get(env):
            return f"refused: {env} is set (this must be run by the owner in a local terminal, not by an agent)"
    try:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            return "refused: needs an interactive terminal (TTY)"
    except Exception:
        return "refused: needs an interactive terminal (TTY)"
    return None


def _confirm(prompt_word: str, input_fn=input) -> bool:
    code = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(4))
    got = input_fn(f"Type {code} to {prompt_word}: ").strip().upper()
    return hmac.compare_digest(got, code)


def op_discover(adb_factory: Callable[[], Optional[Adb]] | None = None) -> dict:
    """Read-only: which adb is trusted, its version, and attached devices (host-side list only)."""
    path, checked = discover_adb()
    out: dict[str, Any] = {"adb": path, "candidates": checked}
    adb = adb_factory() if adb_factory else (Adb(path) if path else None)
    if adb is None:
        out["error"] = ADB_NOT_FOUND
        return out
    out["version"] = adb.version()
    rows = adb.devices()
    for r in rows:
        serial = str(r.get("serial", ""))
        r["eligible_usb_serial"] = usb_transport_ok(adb, r) and r.get("state") == "device"
        if WIRELESS_RE.match(serial):
            r["wireless_address_ok"], r["wireless_detail"] = wireless_address_ok(serial)
    out["devices"] = rows
    out["allow_wireless"] = _bool_setting("allow_wireless")
    if out["allow_wireless"]:
        # Host-side mDNS listing only (no device command). Pairing services are not listed and never used.
        try:
            out["mdns_tls_connect"] = [{**m, "address_ok": wireless_address_ok(m["address"])[0]}
                                       for m in adb.mdns_services()]
        except AdbError as exc:
            out["mdns_error"] = str(exc)
    audit("discover", devices=len(rows))
    return out


def op_trust(serial: Optional[str], adb: Adb, input_fn=input, check_tty: bool = True,
             wireless: bool = False) -> dict:
    """Pin ONE device, always over USB. ``wireless=True`` also opts this device in to Wi-Fi/Tailscale ADB
    (still gated by the ``allow_wireless`` setting); it records ro.serialno + model + build fingerprint.
    Without ``serial`` the existing pin's USB serial is re-verified (e.g. to add --wireless later)."""
    if check_tty and (err := _require_operator_tty()):
        return {"ok": False, "error": err}
    if not serial:
        serial = (load_trusted() or {}).get("serial") or ""
        if not serial:
            return {"ok": False, "error": "no pinned device; run: hermes android-pilot trust --serial <USB SERIAL>"}
    ok, why, fp = check_usb_device(adb, serial)
    if not ok:
        audit("trust", ok=False, reason=why)
        return {"ok": False, "error": why, "fingerprint": fp}
    if wireless and not all(fp.get(k, "").strip() for k in WIRELESS_REQUIRED_KEYS):
        audit("trust", ok=False, reason="wireless_props_missing")
        return {"ok": False, "error": "device does not report ro.serialno/model/build fingerprint; wireless refused"}
    print(f"Device: {fp['ro.product.brand']} {fp['ro.product.model']} ({fp['ro.product.device']}), serial {serial}")
    word = "pin THIS device" + (" and allow it over private Wi-Fi/Tailscale ADB" if wireless else
                                " as the only controllable device")
    if not _confirm(word, input_fn):
        return {"ok": False, "error": "confirmation code mismatch"}
    disarm(reason="re-trust")
    save_trusted({"serial": serial, "fingerprint": {k: fp.get(k, "") for k in PIN_KEYS},
                  "wireless": bool(wireless), "trusted_at": int(time.time())})
    audit("trust", ok=True, model=fp["ro.product.model"], wireless=bool(wireless))
    out = {"ok": True, "serial": serial, "model": fp["ro.product.model"], "wireless": bool(wireless)}
    if wireless and not _bool_setting("allow_wireless"):
        out["note"] = "wireless is recorded for this device but stays off until settings.allow_wireless is true"
    return out


def op_connect(adb: Adb, address: Optional[str] = None, check_tty: bool = True) -> dict:
    """Owner-only: ``adb connect`` the pinned device over Wi-Fi/Tailscale (already paired by the owner).

    Candidates are ``--address IP:PORT`` (needed for Tailscale) or ``adb mdns services``
    ``_adb-tls-connect._tcp`` entries whose instance name carries the pinned ro.serialno. Only
    private/Tailscale IPv4 addresses are connected. Never pairs and never types pairing codes. A
    connected transport that does not match the pin is disconnected again."""
    if check_tty and (err := _require_operator_tty()):
        return {"ok": False, "error": err}
    trusted = load_trusted()
    w_ok, w_why = wireless_enabled(trusted)
    if not w_ok:
        return {"ok": False, "error": f"wireless refused: {w_why}"}
    hw = str(trusted["fingerprint"]["ro.serialno"])
    if address:
        a_ok, a_why = wireless_address_ok(address)
        if not a_ok:
            audit("connect", ok=False, reason="address_refused")
            return {"ok": False, "error": f"{address}: {a_why}"}
        candidates = [address]
    else:
        candidates = []
        for m in adb.mdns_services():
            if not m["name"].startswith(f"adb-{hw}") or not wireless_address_ok(m["address"])[0]:
                continue
            if m["address"] not in candidates:
                candidates.append(m["address"])
        if not candidates:
            return {"ok": False, "error": "no private-range _adb-tls-connect._tcp service for the pinned device "
                                          "(open Wireless debugging on the phone, or pass --address IP:PORT)"}
    attempts = []
    for addr in candidates:
        msg = adb.connect(addr)
        attempts.append({"address": addr, "result": msg[:120]})
        if "connected to" not in msg.lower() or "failed" in msg.lower() or "cannot" in msg.lower():
            continue
        fp = device_fingerprint(adb, addr)
        ok, why = _device_policy(fp, trusted.get("fingerprint"))
        if ok:
            audit("connect", ok=True, transport="wireless")
            return {"ok": True, "serial": addr, "model": fp["ro.product.model"], "attempts": attempts}
        try:
            adb.disconnect(addr)
        except AdbError:
            pass
        attempts[-1]["refused"] = why
    audit("connect", ok=False, reason="no_match")
    return {"ok": False, "error": "no candidate matched the pinned device", "attempts": attempts}


def op_arm(minutes: int, adb: Adb, input_fn=input, check_tty: bool = True, now: float | None = None) -> dict:
    if check_tty and (err := _require_operator_tty()):
        return {"ok": False, "error": err}
    max_ttl = min(HARD_MAX_TTL_MIN, _int_setting("max_ttl_minutes", 1, HARD_MAX_TTL_MIN))
    if not isinstance(minutes, int) or minutes < 1 or minutes > max_ttl:
        return {"ok": False, "error": f"--minutes must be 1..{max_ttl}"}
    trusted = load_trusted()
    if not trusted:
        return {"ok": False, "error": "no trusted device; run: hermes android-pilot trust --serial <SERIAL>"}
    ok, why, serial, fp = resolve_transport(adb, trusted)
    if not ok:
        audit("arm", ok=False, reason=why)
        return {"ok": False, "error": why}
    w, h = adb.screen_size(serial)
    if not _confirm(f"arm control of {fp['ro.product.model']} for {minutes} min", input_fn):
        return {"ok": False, "error": "confirmation code mismatch"}
    now = time.time() if now is None else now
    rec = {"serial": trusted["serial"], "model": fp["ro.product.model"], "width": w, "height": h,
           "armed_at": int(now), "expires_at": int(now) + minutes * 60, "actions_used": 0,
           "max_actions": _int_setting("max_actions_per_arm", 1, HARD_MAX_ACTIONS), "nonce": secrets.token_hex(8)}
    save_arm(rec)
    transport = "usb" if is_usb_serial(serial) else "wireless"
    audit("arm", ok=True, minutes=minutes, transport=transport)
    return {"ok": True, "expires_at": rec["expires_at"], "minutes": minutes, "screen": [w, h], "transport": transport}


def op_status() -> dict:
    trusted = load_trusted()
    arm = load_arm()
    return {"trusted": bool(trusted), "trusted_model": (trusted or {}).get("fingerprint", {}).get("ro.product.model"),
            "trusted_serial_suffix": (trusted or {}).get("serial", "")[-4:] or None,
            "wireless_opt_in": bool((trusted or {}).get("wireless")), "allow_wireless": _bool_setting("allow_wireless"),
            "armed": bool(arm), "expires_in_s": int(arm["expires_at"] - time.time()) if arm else 0,
            "actions_used": (arm or {}).get("actions_used"), "state_dir": str(state_dir())}
