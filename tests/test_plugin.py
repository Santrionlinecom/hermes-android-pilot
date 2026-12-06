"""Tests drive the REAL plugin register() + android_pilot handler with a fake ADB runner (no phone)."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
OWNER = "100000001"  # fake Telegram user id
SERIAL = "ANDR0A1B2C3D4"
FINGERPRINT = "google/panther/panther:14/UQ1A.240205.002/11224170:user/release-keys"
WIP = "192.168.1.97:37917"


def _load_pkg():
    name = "android_pilot_under_test"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py",
                                                  submodule_search_locations=[str(ROOT)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


PKG = _load_pkg()


class FakeCtx:
    def __init__(self, settings=None):
        self.tools, self.hooks, self.cli = {}, {}, {}
        self.settings = settings or {}

    def get_config(self, key, default=None):
        return self.settings.get(key, default)

    def register_tool(self, name, toolset, schema, handler, check_fn=None, **kw):
        self.tools[name] = {"toolset": toolset, "schema": schema, "handler": handler, "check_fn": check_fn}

    def register_hook(self, name, cb, **kw):
        self.hooks[name] = cb

    def register_cli_command(self, name, help, setup_fn, handler_fn=None, description=""):
        self.cli[name] = (setup_fn, handler_fn)


def _png(w=720, h=1600):
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (w, h), (10, 20, 30)).save(buf, "PNG")
    return buf.getvalue()


class FakeProc:
    def __init__(self):
        self.done = False
        self.killed = False

    def poll(self):
        return 0 if self.done else None

    def wait(self, timeout=None):
        self.done = True
        return 0

    def kill(self):
        self.killed = True
        self.done = True


class FakePhone:
    """Simulates `adb` responses for one host; records every argv it is asked to run."""

    def __init__(self):
        self.calls: list[list[str]] = []
        self.devices = [(SERIAL, "device", "usb:1-1 product:panther model:Pixel_7 device:panther transport_id:3")]
        self.props = {"ro.product.brand": "google", "ro.product.manufacturer": "Google", "ro.product.model": "Pixel 7",
                      "ro.product.device": "panther", "ro.kernel.qemu": "", "ro.build.characteristics": "default",
                      "ro.serialno": SERIAL, "ro.build.fingerprint": FINGERPRINT}
        self.serial_props: dict[str, dict] = {}  # per-transport overrides (other phones on the LAN)
        self.mdns = ""
        self.on_connect: dict[str, tuple] = {}  # addr -> devices row added by `adb connect`
        self.pkg = "com.transsion.hilauncher"
        self.locked = False
        self.awake = True
        self.password = False
        self.png = _png()
        self.after_gesture_pkg = None

    def window(self):
        lock = "mShowingLockscreen=true" if self.locked else "mShowingLockscreen=false"
        return (f"  mCurrentFocus=Window{{4f2 u0 {self.pkg}/{self.pkg}.Main}}\n"
                f"  mFocusedApp=ActivityRecord{{91 u0 {self.pkg}/.Main t12}}\n  {lock}\n")

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        if argv == ["version"]:
            return 0, b"Android Debug Bridge version 1.0.41\nVersion 35.0.2\n", b""
        if argv == ["devices", "-l"]:
            body = "".join(f"{s}\t{st} {extra}\n" for s, st, extra in self.devices)
            return 0, ("List of devices attached\n" + body + "\n").encode(), b""
        if argv == ["mdns", "services"]:
            return 0, ("List of discovered mdns services\n" + self.mdns).encode(), b""
        if argv[0] == "connect":
            row = self.on_connect.get(argv[1])
            if row is None:
                return 0, f"failed to connect to {argv[1]}\n".encode(), b""
            if row not in self.devices:
                self.devices.append(row)
            return 0, f"connected to {argv[1]}\n".encode(), b""
        if argv[0] == "disconnect":
            self.devices = [d for d in self.devices if d[0] != argv[1]]
            return 0, f"disconnected {argv[1]}\n".encode(), b""
        rest = argv[2:]
        if rest[:2] == ["shell", "getprop"]:
            props = self.serial_props.get(argv[1], self.props)
            return 0, (props.get(rest[2], "") + "\n").encode(), b""
        if rest == ["shell", "wm", "size"]:
            return 0, b"Physical size: 720x1600\n", b""
        if rest == ["shell", "dumpsys", "window"]:
            return 0, self.window().encode(), b""
        if rest == ["shell", "dumpsys", "power"]:
            return 0, (b"mWakefulness=Awake\n" if self.awake else b"mWakefulness=Asleep\n"), b""
        if rest == ["shell", "dumpsys", "input_method"]:
            t = "0x81" if self.password else "0x1"
            return 0, f"mInputShown=true\n  mCurAttribute: inputType={t} imeOptions=0x6\n".encode(), b""
        if rest == ["exec-out", "screencap", "-p"]:
            return 0, self.png, b""
        if rest[:2] == ["shell", "input"]:
            if self.after_gesture_pkg:
                self.pkg = self.after_gesture_pkg
            return 0, b"", b""
        if rest == ["shell", "pkill", "-INT", "-x", "screenrecord"]:
            return 0, b"", b""
        if rest[:2] == ["exec-out", "cat"]:
            return 0, self.mp4, b""
        if rest[:3] == ["shell", "rm", "-f"]:
            self.removed.append(rest[3])
            return 0, b"", b""
        return 1, b"", b"unexpected"

    mp4 = b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 64
    removed: list = []

    def spawn(self, argv):
        self.calls.append(list(argv))
        self.spawned.append(list(argv))
        return FakeProc()

    spawned: list = []

    def inputs(self):
        return [c[2:] for c in self.calls if c[2:4] == ["shell", "input"]]


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    for var in ("HERMES_SESSION_PLATFORM", "HERMES_PLATFORM", "HERMES_KANBAN_TASK", "HERMES_CRON_SESSION",
                "HERMES_SESSION_CHAT_ID", "HERMES_SESSION_ID", "HERMES_SESSION_KEY", "HERMES_INTERACTIVE",
                "HERMES_EXEC_ASK", "HERMES_GATEWAY_SESSION", "HERMES_SINGLE_QUERY_SESSION"):
        monkeypatch.delenv(var, raising=False)
    core = sys.modules[PKG.__name__ + ".core"] if PKG.__name__ + ".core" in sys.modules else None
    ctx = FakeCtx({"owner_telegram_id": OWNER, "denied_brands": "samsung"})
    PKG.register(ctx)
    core = sys.modules[PKG.__name__ + ".core"]
    phone = FakePhone()
    phone.removed, phone.spawned = [], []
    adb = core.Adb("/fake/platform-tools/adb", runner=phone, spawner=phone.spawn)
    core._REC.clear()
    handler = core.Handler(adb_factory=lambda: adb, identity=lambda: (True, "telegram_owner_dm", "ok"),
                           sleep=lambda s: None)
    core._TURNS.clear()
    core._LAST_GESTURE["t"] = 0.0
    monkeypatch.setattr(core, "_confirm", lambda word, input_fn=None: True)
    return {"core": core, "ctx": ctx, "phone": phone, "adb": adb, "h": handler, "home": tmp_path / "home"}


def turn(core, sid="s1", turn_id="t1", parent=""):
    core.on_pre_llm_call(session_id=sid, turn_id=turn_id, parent_session_id=parent)


def call(h, args, sid="s1", **kw):
    out = h(args, session_id=sid, **kw)
    return out if isinstance(out, dict) else json.loads(out)


def arm(e, minutes=10):
    core = e["core"]
    assert core.op_trust(SERIAL, e["adb"], check_tty=False)["ok"]
    r = core.op_arm(minutes, e["adb"], check_tty=False)
    assert r["ok"], r
    return r


# ------------------------------------------------------------------ registration


def test_register_real_plugin(env):
    ctx, core = env["ctx"], env["core"]
    assert set(ctx.tools) == {"android_pilot"} and "pre_llm_call" in ctx.hooks and "android-pilot" in ctx.cli
    assert ctx.tools["android_pilot"]["schema"]["parameters"]["additionalProperties"] is False
    assert ctx.tools["android_pilot"]["check_fn"]() is False  # unarmed by default -> tool hidden


def test_registered_handler_is_the_one_exercised(env):
    h = env["ctx"].tools["android_pilot"]["handler"]
    out = json.loads(h({"action": "tap", "x": 1, "y": 1}, session_id="zz"))
    assert out["ok"] is False  # registered handler fails closed in this non-gateway, non-TTY test process
    assert out["code"] in {"denied_identity", "not_armed"}


def test_registered_handler_with_real_identity_gate(env):
    """The handler object register() gave Hermes, using the REAL caller_identity, fake ADB only."""
    import contextvars
    core = env["core"]
    h = env["ctx"].tools["android_pilot"]["handler"]
    h.adb_factory = lambda: env["adb"]
    h.sleep = lambda s: None
    arm(env)

    def run(**vars_):
        _bind(**vars_)
        turn(core, sid="tg1", turn_id=str(len(env["phone"].calls)))
        return json.loads(h({"action": "tap", "x": 10, "y": 10}, session_id="tg1"))
    ok = contextvars.copy_context().run(run, platform="telegram", chat_id=OWNER, chat_type="dm", user_id=OWNER)
    assert ok["ok"] and ok["code"] == "done", ok
    grp = contextvars.copy_context().run(run, platform="telegram", chat_id="-1001", chat_type="group", user_id=OWNER)
    other = contextvars.copy_context().run(run, platform="telegram", chat_id="777", chat_type="dm", user_id="777")
    assert grp["code"] == other["code"] == "denied_identity"
    assert env["phone"].inputs() == [["shell", "input", "tap", "10", "10"]]


# ------------------------------------------------------------------ argv allowlist


@pytest.mark.parametrize("argv", [
    ["shell", "ls"], ["-s", SERIAL, "shell", "rm", "-rf", "/sdcard"],
    ["-s", SERIAL, "shell", "input", "tap", "1;reboot", "2"],
    ["-s", SERIAL, "shell", "input", "text", "a;reboot"], ["-s", SERIAL, "shell", "input", "text", "$(id)"],
    ["-s", "192.168.1.5:5555", "shell", "input", "tap", "1", "2"], ["-s", "emulator5554", "get-state"],
    ["-s", SERIAL, "shell", "am", "start", "x"], ["-s", SERIAL, "pull", "/sdcard/DCIM"],
    ["-s", SERIAL, "shell", "getprop", "persist.sys.anything"], ["-s", SERIAL, "shell", "dumpsys", "package"],
    ["-s", SERIAL, "shell", "input", "keyevent", "KEYCODE_POWER"], ["connect", "1.2.3.4"], ["tcpip", "5555"],
    ["-s", SERIAL, "shell", "settings", "put", "x", "y"], ["-s", SERIAL, "install", "a.apk"],
])
def test_validate_argv_refuses(env, argv):
    assert env["core"].validate_argv(argv) is False


def test_adb_call_refuses_before_running(env):
    core, phone = env["core"], env["phone"]
    with pytest.raises(core.AdbError):
        env["adb"].call(["-s", SERIAL, "shell", "reboot"])
    assert phone.calls == []


# ------------------------------------------------------------------ unarmed / arm / identity


def test_unarmed_fails_closed(env):
    core, h = env["core"], env["h"]
    turn(core)
    assert call(h, {"action": "status"})["code"] == "not_armed"
    assert call(h, {"action": "tap", "x": 5, "y": 5})["code"] == "not_armed"
    assert env["phone"].calls == []


@pytest.mark.parametrize("mutate,expect", [
    (lambda p: setattr(p, "props", {**p.props, "ro.product.brand": "samsung",
                                    "ro.product.manufacturer": "samsung"}), "denied_brands"),
    (lambda p: setattr(p, "props", {**p.props, "ro.kernel.qemu": "1"}), "emulator"),
    (lambda p: setattr(p, "devices", [(SERIAL, "unauthorized", "usb:1-1")]), "unauthorized"),
    (lambda p: setattr(p, "devices", [(SERIAL, "device", "product:x model:y transport_id:2")]), "USB"),
    (lambda p: setattr(p, "devices", [("192.168.1.5:5555", "device", "product:x transport_id:2")]), "not attached"),
    (lambda p: setattr(p, "devices", []), "not attached"),
])
def test_trust_rejects(env, mutate, expect):
    mutate(env["phone"])
    r = env["core"].op_trust(SERIAL, env["adb"], check_tty=False)
    assert r["ok"] is False and expect.lower() in r["error"].lower()
    assert env["core"].load_trusted() is None


@pytest.mark.parametrize("serial", ["192.168.1.9:5555", "emulator-5554", "adb-XYZ._adb-tls-connect._tcp", ""])
def test_trust_rejects_network_and_emulator_serials(env, serial):
    r = env["core"].op_trust(serial, env["adb"], check_tty=False)
    assert r["ok"] is False and env["phone"].calls == []


def test_confirmation_mismatch_does_not_pin(env, monkeypatch):
    core = env["core"]
    monkeypatch.undo()  # restore the real _confirm (and env), then re-point HERMES_HOME
    monkeypatch.setenv("HERMES_HOME", str(env["home"]))
    r = core.op_trust(SERIAL, env["adb"], input_fn=lambda prompt: "WRONG", check_tty=False)
    assert r == {"ok": False, "error": "confirmation code mismatch"}


def test_operator_commands_refuse_agent_context(env, monkeypatch):
    monkeypatch.setenv("HERMES_SESSION_PLATFORM", "telegram")
    r = env["core"].op_arm(5, env["adb"])
    assert r["ok"] is False and "HERMES_SESSION_PLATFORM" in r["error"]
    monkeypatch.delenv("HERMES_SESSION_PLATFORM")
    r = env["core"].op_trust(SERIAL, env["adb"])  # pytest stdin is not a TTY
    assert r["ok"] is False and "TTY" in r["error"]


def test_arm_ttl_bounds_and_requires_trust(env):
    core = env["core"]
    assert "no trusted device" in core.op_arm(5, env["adb"], check_tty=False)["error"]
    core.op_trust(SERIAL, env["adb"], check_tty=False)
    assert core.op_arm(0, env["adb"], check_tty=False)["ok"] is False
    assert core.op_arm(31, env["adb"], check_tty=False)["ok"] is False
    assert core.op_arm(30, env["adb"], check_tty=False)["ok"] is True
    assert env["ctx"].tools["android_pilot"]["check_fn"]() is True


def _bind(**kw):
    from gateway.session_context import set_session_vars
    return set_session_vars(**kw)


@pytest.mark.parametrize("ctxvars,ok", [
    (dict(platform="telegram", chat_id=OWNER, chat_type="dm", user_id=OWNER), True),
    (dict(platform="telegram", chat_id="-100123", chat_type="group", user_id=OWNER), False),
    (dict(platform="telegram", chat_id="555", chat_type="dm", user_id="555"), False),
    (dict(platform="telegram", chat_id=OWNER, chat_type="dm", user_id=OWNER, actor_id="555"), False),
    (dict(platform="telegram", chat_id=OWNER, chat_type="dm", user_id=OWNER, cron_session="1"), False),
    (dict(platform="discord", chat_id=OWNER, chat_type="dm", user_id=OWNER), False),
    (dict(platform="api_server", chat_id=OWNER, user_id=OWNER), False),
    (dict(platform="whatsapp", chat_id=OWNER, chat_type="dm", user_id=OWNER), False),
])
def test_real_identity_gate(env, ctxvars, ok):
    import contextvars
    core = env["core"]

    def run():
        _bind(**ctxvars)
        return core.caller_identity()
    allowed, kind, reason = contextvars.copy_context().run(run)
    assert allowed is ok, (kind, reason)


def test_identity_absorbed_turn_has_no_actor(env):
    import contextvars
    from types import SimpleNamespace
    core = env["core"]

    def run():
        _bind(platform="telegram", chat_id=OWNER, chat_type="dm", user_id=OWNER,
              turn_event=SimpleNamespace(user_id=""))
        return core.caller_identity()
    assert contextvars.copy_context().run(run)[0] is False


def test_identity_unbound_in_gateway(env, monkeypatch):
    import gateway.status as status
    from unittest.mock import Mock
    probe = Mock(return_value=os.getpid())
    monkeypatch.setattr(status, "get_running_pid", probe)
    monkeypatch.setattr(sys, "stdin", type("T", (), {"isatty": lambda self: True})())
    assert env["core"].caller_identity()[:2] == (False, "gateway")
    probe.assert_called_once_with(cleanup_stale=False)


@pytest.mark.parametrize("gateway_pid", [None, os.getppid()])
def test_identity_other_gateway_or_without_tty(env, monkeypatch, gateway_pid):
    import gateway.status as status
    from unittest.mock import Mock
    core = env["core"]
    probe = Mock(return_value=gateway_pid)
    monkeypatch.setattr(status, "get_running_pid", probe)
    assert core.caller_identity()[0] is False  # pytest stdin is not a TTY
    probe.assert_called_once_with(cleanup_stale=False)
    monkeypatch.setattr(sys, "stdin", type("T", (), {"isatty": lambda self: True})())
    assert core.caller_identity() == (True, "local_cli", "ok")
    monkeypatch.setenv("HERMES_KANBAN_TASK", "1")
    assert core.caller_identity()[0] is False
    monkeypatch.delenv("HERMES_KANBAN_TASK")
    core.SETTINGS["allow_local_cli"] = False
    assert core.caller_identity()[0] is False
    core.SETTINGS["allow_local_cli"] = True


@pytest.mark.parametrize("failure", ["import", "call"])
def test_identity_gateway_status_unavailable_fails_closed(env, monkeypatch, failure):
    import gateway.status as status
    from unittest.mock import Mock
    if failure == "import":
        monkeypatch.delattr(status, "get_running_pid")
    else:
        monkeypatch.setattr(status, "get_running_pid", Mock(side_effect=RuntimeError("unavailable")))
    monkeypatch.setattr(sys, "stdin", type("T", (), {"isatty": lambda self: True})())
    assert env["core"].caller_identity()[:2] == (False, "gateway")


def test_handler_denies_unauthorized_before_any_adb(env):
    core = env["core"]
    arm(env)
    env["phone"].calls.clear()
    h = core.Handler(adb_factory=lambda: env["adb"], identity=lambda: (False, "telegram", "sender is not the owner"))
    turn(core)
    for a in ({"action": "tap", "x": 1, "y": 1}, {"action": "screenshot"}, {"action": "status"},
              {"action": "disarm"}):
        assert call(h, a)["code"] == "denied_identity"
    assert env["phone"].calls == [] and core.is_armed()


# ------------------------------------------------------------------ gestures + budget


def test_tap_one_step_per_message(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    turn(core, turn_id="t1")
    r = call(h, {"action": "tap", "x": 100, "y": 200})
    assert r["ok"] and r["code"] == "done" and r["foreground_after"] == "com.transsion.hilauncher"
    assert phone.inputs()[-1] == ["shell", "input", "tap", "100", "200"]
    assert call(h, {"action": "tap", "x": 100, "y": 200})["code"] == "step_limit"
    turn(core, turn_id="t2")
    assert call(h, {"action": "key", "key": "home"})["ok"]
    assert phone.inputs()[-1] == ["shell", "input", "keyevent", "KEYCODE_HOME"]


def test_no_turn_or_subagent_gets_no_budget(env):
    core, h = env["core"], env["h"]
    arm(env)
    assert call(h, {"action": "tap", "x": 1, "y": 1}, sid="never-opened")["code"] == "step_limit"
    turn(core, sid="child", parent="s1")
    assert call(h, {"action": "tap", "x": 1, "y": 1}, sid="child")["code"] == "step_limit"
    turn(core)
    assert call(h, {"action": "tap", "x": 1, "y": 1}, turn_origin="plugin_fork:x")["code"] == "denied_context"


@pytest.mark.parametrize("args,argv", [
    ({"action": "long_press", "x": 10, "y": 20}, ["swipe", "10", "20", "10", "20", "800"]),
    ({"action": "swipe", "x": 10, "y": 900, "x2": 10, "y2": 100, "duration_ms": 400},
     ["swipe", "10", "900", "10", "100", "400"]),
    ({"action": "scroll", "direction": "down"}, ["swipe", "360", "1280", "360", "320", "350"]),
    ({"action": "key", "key": "recents"}, ["keyevent", "KEYCODE_APP_SWITCH"]),
    ({"action": "text", "text": "resep nasi goreng"}, ["text", "resep%snasi%sgoreng"]),
])
def test_gesture_argv(env, args, argv):
    core, h = env["core"], env["h"]
    arm(env)
    turn(core)
    r = call(h, args)
    assert r["ok"], r
    assert env["phone"].inputs()[-1] == ["shell", "input", *argv]


@pytest.mark.parametrize("args", [
    {"action": "tap", "x": 720, "y": 5}, {"action": "tap", "x": 5, "y": 1600},
    {"action": "tap", "x": -1, "y": 5}, {"action": "tap", "x": "5", "y": 5}, {"action": "tap", "x": True, "y": 1},
    {"action": "tap", "x": 1}, {"action": "tap", "x": 1, "y": 1, "text": "hi"},
    {"action": "key", "key": "power"}, {"action": "launch", "package": "com.whatsapp"},
    {"action": "shell", "cmd": "ls"}, {"action": "long_press", "x": 1, "y": 1, "duration_ms": 3000},
    {"action": "text", "text": "123456"}, {"action": "text", "text": "password saya"},
    {"action": "text", "text": "a; reboot"}, {"action": "text", "text": "x" * 65},
    {"action": "text", "text": "kode OTP"}, {"action": "text", "text": "-n hi"}, {"action": "text", "text": "a?b"},
    {"action": "screenshot", "x": 1},
])
def test_invalid_args_never_reach_phone(env, args):
    core, h = env["core"], env["h"]
    arm(env)
    turn(core)
    env["phone"].calls.clear()
    r = call(h, args)
    assert r["ok"] is False and r["code"] == "invalid_args", r
    assert env["phone"].inputs() == []


# ------------------------------------------------------------------ screen state policy


def test_locked_and_screen_off(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    phone.locked = True
    turn(core)
    assert call(h, {"action": "screenshot"})["code"] == "locked"
    turn(core, turn_id="t2")
    assert call(h, {"action": "key", "key": "home"})["code"] == "locked"
    phone.locked, phone.awake = False, False
    turn(core, turn_id="t3")
    assert call(h, {"action": "tap", "x": 1, "y": 1})["code"] == "screen_off"
    assert phone.inputs() == []


@pytest.mark.parametrize("pkg", ["com.whatsapp", "org.telegram.messenger", "com.android.settings",
                                 "com.google.android.permissioncontroller", "id.dana", "com.bca",
                                 "com.gojek.app", "com.android.vending", "com.google.android.apps.messaging",
                                 "com.android.systemui", "com.transsion.phonemaster", "com.google.android.gm",
                                 "com.android.gallery3d", ""])
def test_sensitive_foreground_blocks_all_but_home_back(env, pkg):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    phone.pkg = pkg
    turn(core)
    assert call(h, {"action": "tap", "x": 5, "y": 5})["code"] == "sensitive_screen"
    turn(core, turn_id="t2")
    assert call(h, {"action": "screenshot"})["code"] == "sensitive_screen"
    turn(core, turn_id="t3")
    assert call(h, {"action": "key", "key": "recents"})["code"] == "sensitive_screen"
    turn(core, turn_id="t4")
    assert call(h, {"action": "key", "key": "back"})["ok"] is True
    assert phone.inputs() == [["shell", "input", "keyevent", "KEYCODE_BACK"]]


def test_password_field_blocks_text_and_taps(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    phone.pkg, phone.password = "com.android.chrome", True
    turn(core)
    assert call(h, {"action": "text", "text": "hello"})["code"] == "sensitive_screen"
    turn(core, turn_id="t2")
    assert call(h, {"action": "tap", "x": 5, "y": 5})["code"] == "sensitive_screen"
    assert phone.inputs() == []


def test_gesture_into_sensitive_app_warns_and_skips_capture(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    phone.after_gesture_pkg = "com.whatsapp"
    turn(core)
    r = call(h, {"action": "tap", "x": 50, "y": 50, "capture_after": True})
    assert r["ok"] and "warning" in r and r["capture"] == "skipped"
    turn(core, turn_id="t2")
    assert call(h, {"action": "tap", "x": 50, "y": 50})["code"] == "sensitive_screen"


# ------------------------------------------------------------------ screenshot


def test_screenshot_is_in_memory_multimodal_and_not_saved(env):
    core, h, home = env["core"], env["h"], env["home"]
    arm(env)
    turn(core)
    r = h({"action": "screenshot"}, session_id="s1")
    assert isinstance(r, dict) and r["_multimodal"] is True
    assert r["content"][1]["image_url"]["url"].startswith("data:image/jpeg;base64,")
    assert "720x1600" in r["text_summary"]
    files = {p.name for p in (home / "android-pilot").iterdir()}
    assert files <= {"trusted.json", "arm.json", "audit.jsonl", ".hmac_key"}
    assert not list(home.rglob("*.png")) and not list(home.rglob("*.jpg"))
    turn(core, turn_id="t2")
    assert h({"action": "screenshot"}, session_id="s1")["_multimodal"]
    assert h({"action": "screenshot"}, session_id="s1")["_multimodal"]
    assert call(h, {"action": "screenshot"})["code"] == "step_limit"  # captures_per_turn=2


def test_screenshot_discarded_if_screen_turns_sensitive(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    orig = phone.__call__

    def runner(argv, timeout):
        out = orig(argv, timeout)
        if argv[2:] == ["exec-out", "screencap", "-p"]:
            phone.pkg = "com.whatsapp"  # notification tapped / app switched during capture
        return out
    env["adb"].runner = runner
    turn(core)
    r = call(h, {"action": "screenshot"})
    assert r["ok"] is False and r["capture"] == "discarded"


def test_gesture_with_capture_after(env):
    core, h = env["core"], env["h"]
    arm(env)
    turn(core)
    r = h({"action": "scroll", "direction": "up", "capture_after": True}, session_id="s1")
    assert isinstance(r, dict) and r["_multimodal"]


# ------------------------------------------------------------------ device pinning / expiry / revoke


def test_swapped_device_disarms(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    phone.props = {**phone.props, "ro.product.model": "Pixel 8"}
    turn(core)
    r = call(h, {"action": "tap", "x": 1, "y": 1})
    assert r["code"] == "device_mismatch" and not core.is_armed()
    assert phone.inputs() == []


def test_samsung_on_same_serial_refused(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    phone.props = {**phone.props, "ro.product.brand": "samsung", "ro.product.manufacturer": "samsung"}
    turn(core)
    assert call(h, {"action": "screenshot"})["code"] == "device_mismatch"
    assert not core.is_armed()


def test_pinned_device_unplugged_or_over_network(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    phone.devices = [("192.168.1.7:5555", "device", "product:x transport_id:9"),
                     ("R58M12345AB", "device", "usb:1-2 model:SM_A105F")]
    turn(core)
    assert call(h, {"action": "tap", "x": 1, "y": 1})["code"] == "device_mismatch"
    assert not any(c[:2] == ["-s", "R58M12345AB"] or c[:2] == ["-s", "192.168.1.7:5555"] for c in phone.calls)


def test_expiry_and_tamper(env):
    core, h = env["core"], env["h"]
    arm(env, minutes=1)
    late = core.Handler(adb_factory=lambda: env["adb"], identity=lambda: (True, "x", "ok"),
                        clock=lambda: 4102444800.0, sleep=lambda s: None)
    turn(core)
    assert call(late, {"action": "tap", "x": 1, "y": 1})["code"] == "not_armed"
    assert not core.arm_path().exists()
    arm(env, minutes=1)
    rec = json.loads(core.arm_path().read_text())
    rec["expires_at"] += 10 ** 6  # tamper without the key
    core.arm_path().write_text(json.dumps(rec))
    assert core.load_arm() is None and not core.is_armed()


def test_action_cap_per_arm(env):
    core, h = env["core"], env["h"]
    core.SETTINGS["max_actions_per_arm"] = 2
    try:
        arm(env)
        for i in range(2):
            turn(core, turn_id=f"t{i}")
            assert call(h, {"action": "tap", "x": 1, "y": 1})["ok"]
        turn(core, turn_id="t9")
        assert call(h, {"action": "tap", "x": 1, "y": 1})["code"] == "not_armed"
    finally:
        core.SETTINGS["max_actions_per_arm"] = 120


def test_disarm_and_revoke(env):
    core, h = env["core"], env["h"]
    arm(env)
    turn(core)
    assert call(h, {"action": "disarm"}) == {"ok": True, "action": "disarm", "code": "disarmed", "was_armed": True}
    assert not core.is_armed()
    arm(env)
    assert core.revoke() == {"disarmed": True, "trust_removed": True}
    assert core.load_trusted() is None and "no trusted device" in core.op_arm(5, env["adb"], check_tty=False)["error"]


def test_audit_log_has_no_text_or_images(env):
    core, h = env["core"], env["h"]
    arm(env)
    turn(core)
    call(h, {"action": "text", "text": "halo dunia"})
    turn(core, turn_id="t2")
    h({"action": "screenshot"}, session_id="s1")
    log = (env["home"] / "android-pilot" / "audit.jsonl").read_text()
    assert "halo" not in log and "base64" not in log and '"text_len": 10' in log
    mode = (env["home"] / "android-pilot" / "audit.jsonl").stat().st_mode & 0o777
    assert mode == 0o600


def test_discover_is_read_only(env):
    core = env["core"]
    out = core.op_discover(adb_factory=lambda: env["adb"])
    assert out["devices"][0]["eligible_usb_serial"] is True
    assert env["phone"].calls == [["version"], ["devices", "-l"]]


def test_adb_binary_trust_checks(env, tmp_path):
    core = env["core"]
    assert core.check_adb_binary("relative/adb")[0] is False
    d = tmp_path / "platform-tools"
    d.mkdir()
    f = d / "adb"
    f.write_text("#!/bin/sh\n")
    os.chmod(f, 0o755)
    assert core.check_adb_binary(str(f)) == (True, "ok")
    os.chmod(f, 0o777)
    assert core.check_adb_binary(str(f))[0] is False
    other = tmp_path / "bin"
    other.mkdir()
    (other / "adb").write_text("x")
    assert core.check_adb_binary(str(other / "adb"))[0] is False
    link = d / "adb.exe"
    link.symlink_to(f)
    assert core.check_adb_binary(str(link))[0] is False


def test_windows_adb_exe_has_no_usb_field(env):
    """Windows adb.exe `devices -l` never prints usb:..., so the serial shape is the USB proof there."""
    core, phone = env["core"], env["phone"]
    phone.devices = [(SERIAL, "device", "product:panther model:Pixel_7 device:panther transport_id:1"),
                     ("192.168.1.5:5555", "device", "product:x transport_id:2"),
                     ("adb-ABC123._adb-tls-connect._tcp", "device", "transport_id:4"),
                     ("emulator-5554", "device", "product:sdk transport_id:5")]
    exe = core.Adb("/mnt/c/x/platform-tools/adb.exe", runner=phone)
    lin = core.Adb("/opt/platform-tools/adb", runner=phone)
    assert core.check_usb_device(exe, SERIAL)[0] is True
    assert core.check_usb_device(lin, SERIAL)[1] == "device is not on a USB transport"
    rows = core.op_discover(adb_factory=lambda: exe)["devices"]
    assert [r["eligible_usb_serial"] for r in rows] == [True, False, False, False]
    for bad in ("192.168.1.5:5555", "adb-ABC123._adb-tls-connect._tcp", "emulator-5554"):
        assert core.check_usb_device(exe, bad)[0] is False


def test_unknown_or_systemui_focus_fails_closed(env):
    core = env["core"]
    st = core.parse_window("  mCurrentFocus=null\n  mFocusedApp=ActivityRecord{1 u0 com.transsion.hilauncher/.M t1}\n")
    assert st["focus_package"] == "" and core.package_is_sensitive("")
    st = core.parse_window("  mCurrentFocus=Window{9 u0 NotificationShade}\n")
    assert st["focus_package"] == "com.android.systemui" and core.package_is_sensitive(st["focus_package"])
    assert core.parse_window("  mCurrentFocus=Window{9 u0 Keyguard}\n")["locked"] is True
    ime = core.parse_ime("mInputShown=true\n inputType=0x12\n")  # numberPassword (PIN pad)
    assert ime["password_field"] is True


# ------------------------------------------------------------------ generic Android brands


@pytest.mark.parametrize("brand", ["TECNO", "Xiaomi", "itel", "google"])
def test_any_physical_usb_android_brand_can_be_pinned(env, brand):
    env["phone"].props = {**env["phone"].props, "ro.product.brand": brand, "ro.product.manufacturer": brand}
    r = env["core"].op_trust(SERIAL, env["adb"], check_tty=False)
    assert r["ok"] is True and env["core"].load_trusted()["serial"] == SERIAL


def test_allowed_brands_restricts_and_denied_brands_configurable(env):
    core, phone = env["core"], env["phone"]
    core.SETTINGS["allowed_brands"] = "itel"
    r = core.op_trust(SERIAL, env["adb"], check_tty=False)
    assert r["ok"] is False and "allowed_brands" in r["error"] and core.load_trusted() is None
    phone.props = {**phone.props, "ro.product.brand": "Itel", "ro.product.manufacturer": "ITEL"}
    assert core.op_trust(SERIAL, env["adb"], check_tty=False)["ok"] is True
    core.SETTINGS["allowed_brands"] = ""
    core.SETTINGS["denied_brands"] = "itel, tecno"
    core.revoke()
    r = core.op_trust(SERIAL, env["adb"], check_tty=False)
    assert r["ok"] is False and "denied_brands" in r["error"]


def test_public_defaults_and_ids():
    core = sys.modules[PKG.__name__ + ".core"]
    assert core.PLUGIN_ID == "android-pilot"
    assert core.DEFAULTS["owner_telegram_id"] == ""  # Telegram driving is off until the owner sets an id
    assert core.DEFAULTS["denied_brands"] == "" and core.DEFAULTS["allowed_brands"] == ""
    assert core.DEFAULTS["allow_wireless"] is False
    assert core.SCHEMA["name"] == "android_pilot"


# ------------------------------------------------------------------ pinned wireless ADB (LAN / Tailscale)

W_ROW = (WIP, "device", "product:panther model:Pixel_7 device:panther transport_id:7")


def pin_wireless(e, allow=True, wireless=True):
    core = e["core"]
    core.SETTINGS["allow_wireless"] = allow
    r = core.op_trust(SERIAL, e["adb"], check_tty=False, wireless=wireless)
    assert r["ok"] and r["wireless"] is wireless, r
    return r


def calls_to(phone, serial):
    return [c for c in phone.calls if c[:2] == ["-s", serial]]


@pytest.mark.parametrize("addr", [WIP, "10.1.2.3:41001", "172.20.0.5:35555", "100.101.102.103:40123"])
def test_wireless_accepted_when_pin_matches_and_allowed(env, addr):
    core, h, phone = env["core"], env["h"], env["phone"]
    pin_wireless(env)
    phone.devices = [(addr, "device", "product:panther model:Pixel_7 device:panther transport_id:7")]
    r = core.op_arm(10, env["adb"], check_tty=False)
    assert r["ok"] and r["transport"] == "wireless", r
    turn(core)
    assert call(h, {"action": "tap", "x": 100, "y": 200})["code"] == "done"
    assert ["-s", addr, "shell", "input", "tap", "100", "200"] in phone.calls
    assert all(c[:2] == ["-s", addr] for c in phone.calls if c[0] == "-s" and c[1] != SERIAL)


def test_wireless_refused_when_allow_wireless_false(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    pin_wireless(env, allow=True)
    assert core.op_arm(10, env["adb"], check_tty=False)["transport"] == "usb"
    core.SETTINGS["allow_wireless"] = False
    phone.devices = [W_ROW]
    phone.calls.clear()
    turn(core)
    r = call(h, {"action": "tap", "x": 1, "y": 1})
    assert r["code"] == "device_mismatch" and "allow_wireless is false" in r["error"] and not core.is_armed()
    assert calls_to(phone, WIP) == []
    assert core.validate_argv(["-s", WIP, "shell", "wm", "size"]) is False
    assert core.validate_argv(["connect", WIP]) is False
    assert "allow_wireless" in core.op_arm(5, env["adb"], check_tty=False)["error"]


def test_wireless_refused_without_per_device_opt_in(env):
    core, phone = env["core"], env["phone"]
    pin_wireless(env, allow=True, wireless=False)  # plain USB pin
    phone.devices = [W_ROW]
    r = core.op_arm(5, env["adb"], check_tty=False)
    assert r["ok"] is False and "opted in" in r["error"] and calls_to(phone, WIP) == []
    assert "opted in" in core.op_connect(env["adb"], address=WIP, check_tty=False)["error"]


@pytest.mark.parametrize("addr", ["8.8.8.8:37917", "1.2.3.4:5555", "203.0.113.7:5555", "127.0.0.1:5555",
                                  "100.128.0.1:5555", "169.254.1.2:40000", "172.32.0.1:40000",
                                  "192.168.001.97:37917", "192.168.1.97:0", "192.168.1.97:70000"])
def test_wireless_refused_public_or_odd_address(env, addr):
    core, phone = env["core"], env["phone"]
    pin_wireless(env)
    phone.devices = [(addr, "device", "product:panther transport_id:8")]
    phone.serial_props[addr] = dict(phone.props)  # even a perfect clone is never asked
    r = core.op_arm(5, env["adb"], check_tty=False)
    assert r["ok"] is False and calls_to(phone, addr) == []
    assert core.wireless_address_ok(addr)[0] is False
    assert core.validate_argv(["-s", addr, "shell", "wm", "size"]) is False
    assert core.validate_argv(["connect", addr]) is False
    phone.calls.clear()
    assert core.op_connect(env["adb"], address=addr, check_tty=False)["ok"] is False
    assert phone.calls == []


@pytest.mark.parametrize("key", ["ro.serialno", "ro.build.fingerprint", "ro.product.model"])
def test_wireless_refused_on_identity_mismatch(env, key):
    core, h, phone = env["core"], env["h"], env["phone"]
    pin_wireless(env)
    core.op_arm(10, env["adb"], check_tty=False)
    phone.devices = [W_ROW]
    phone.serial_props[WIP] = {**phone.props, key: "SOMETHING-ELSE"}
    turn(core)
    r = call(h, {"action": "tap", "x": 1, "y": 1})
    assert r["code"] == "device_mismatch" and key in r["error"] and not core.is_armed()
    assert phone.inputs() == []
    assert core.op_arm(5, env["adb"], check_tty=False)["ok"] is False


def test_wireless_emulator_or_denied_brand_refused(env):
    core, phone = env["core"], env["phone"]
    pin_wireless(env)
    phone.devices = [W_ROW]
    phone.serial_props[WIP] = {**phone.props, "ro.kernel.qemu": "1"}
    assert "emulator" in core.op_arm(5, env["adb"], check_tty=False)["error"]
    phone.serial_props[WIP] = {**phone.props, "ro.product.manufacturer": "samsung"}
    assert "denied_brands" in core.op_arm(5, env["adb"], check_tty=False)["error"]
    assert core.validate_argv(["-s", "emulator-5554", "get-state"]) is False


def test_multiple_devices_picks_only_the_pinned_one(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    pin_wireless(env)
    other_lan, other_ts, other_usb = "192.168.1.50:40001", "100.80.1.2:39999", "R58M12345AB"
    phone.devices = [(other_lan, "device", "transport_id:5"), W_ROW, (other_ts, "device", "transport_id:6"),
                     (other_usb, "device", "usb:1-2 model:SM_A105F"), ("8.8.8.8:5555", "device", "transport_id:9")]
    phone.serial_props[other_lan] = {**phone.props, "ro.serialno": "OTHERPHONE1", "ro.build.fingerprint": "x/y/z"}
    phone.serial_props[other_ts] = {**phone.props, "ro.serialno": "OTHERPHONE2"}
    r = core.op_arm(10, env["adb"], check_tty=False)
    assert r["ok"] and r["transport"] == "wireless", r
    turn(core)
    assert call(h, {"action": "key", "key": "home"})["ok"]
    assert phone.inputs() == [["shell", "input", "keyevent", "KEYCODE_HOME"]]
    assert ["-s", WIP, "shell", "input", "keyevent", "KEYCODE_HOME"] in phone.calls
    for bad in (other_usb, "8.8.8.8:5555"):
        assert calls_to(phone, bad) == []
    for other in (other_lan, other_ts):  # only read-only identity getprops, never input/screencap/dumpsys
        assert calls_to(phone, other) and all(c[2:4] == ["shell", "getprop"] for c in calls_to(phone, other))


def test_usb_preferred_and_ambiguous_wireless_refused(env):
    core, phone = env["core"], env["phone"]
    pin_wireless(env)
    phone.devices = [W_ROW, (SERIAL, "device", "usb:1-1 product:panther")]
    assert core.op_arm(10, env["adb"], check_tty=False)["transport"] == "usb"
    phone.devices = [W_ROW, ("10.0.0.7:41000", "device", "transport_id:3")]  # cloned identity on a 2nd address
    r = core.resolve_transport(env["adb"], core.load_trusted())
    assert r[0] is False and "several wireless" in r[1]


def test_trust_wireless_needs_usb_and_identity_props(env):
    core, phone = env["core"], env["phone"]
    core.SETTINGS["allow_wireless"] = True
    phone.devices = [W_ROW]
    assert core.op_trust(WIP, env["adb"], check_tty=False, wireless=True)["ok"] is False  # never pin over Wi-Fi
    phone.devices = [(SERIAL, "device", "usb:1-1")]
    phone.props = {**phone.props, "ro.serialno": ""}
    r = core.op_trust(SERIAL, env["adb"], check_tty=False, wireless=True)
    assert r["ok"] is False and "ro.serialno" in r["error"] and core.load_trusted() is None
    phone.props = {**phone.props, "ro.serialno": SERIAL}
    assert core.op_trust(SERIAL, env["adb"], check_tty=False)["wireless"] is False
    r = core.op_trust(None, env["adb"], check_tty=False, wireless=True)  # upgrade the existing pin over USB
    assert r["ok"] and r["wireless"] and core.load_trusted()["fingerprint"]["ro.build.fingerprint"] == FINGERPRINT
    core.SETTINGS["allow_wireless"] = False
    assert "allow_wireless" in core.op_trust(None, env["adb"], check_tty=False, wireless=True)["note"]


def test_connect_via_mdns_only_pinned_private_and_never_pairs(env):
    core, phone = env["core"], env["phone"]
    pin_wireless(env)
    phone.mdns = (f"adb-{SERIAL}-AbCdEf\t_adb-tls-pairing._tcp\t192.168.1.97:41234\n"
                  f"adb-{SERIAL}-AbCdEf\t_adb-tls-connect._tcp\t8.8.8.8:37917\n"
                  f"adb-OTHERPHONE1-Zz\t_adb-tls-connect._tcp\t192.168.1.50:40001\n"
                  f"adb-{SERIAL}-AbCdEf\t_adb-tls-connect._tcp\t{WIP}\n")
    phone.on_connect[WIP] = W_ROW
    phone.devices = []
    phone.calls.clear()
    r = core.op_connect(env["adb"], check_tty=False)
    assert r["ok"] and r["serial"] == WIP, r
    top = [c for c in phone.calls if c[0] != "-s"]
    assert top == [["mdns", "services"], ["connect", WIP]]
    assert not any("pair" in c for c in phone.calls)
    assert core.op_arm(5, env["adb"], check_tty=False)["transport"] == "wireless"


def test_connect_disconnects_a_transport_that_is_not_the_pin(env):
    core, phone = env["core"], env["phone"]
    pin_wireless(env)
    impostor = "100.70.0.9:40500"
    phone.on_connect[impostor] = (impostor, "device", "transport_id:4")
    phone.serial_props[impostor] = {**phone.props, "ro.build.fingerprint": "evil/build"}
    r = core.op_connect(env["adb"], address=impostor, check_tty=False)
    assert r["ok"] is False and "ro.build.fingerprint" in r["attempts"][0]["refused"]
    assert ["disconnect", impostor] in phone.calls and all(d[0] != impostor for d in phone.devices)
    assert core.op_connect(env["adb"], address=impostor)["ok"] is False  # pytest stdin: no TTY


def test_discover_lists_mdns_only_when_wireless_allowed(env):
    core, phone = env["core"], env["phone"]
    phone.devices.append(W_ROW)
    out = core.op_discover(adb_factory=lambda: env["adb"])
    assert "mdns_tls_connect" not in out and out["devices"][1]["wireless_address_ok"] is True
    core.SETTINGS["allow_wireless"] = True
    phone.mdns = f"adb-{SERIAL}-x\t_adb-tls-connect._tcp\t{WIP}\nadb-y\t_adb-tls-connect._tcp\t8.8.4.4:1\n"
    out = core.op_discover(adb_factory=lambda: env["adb"])
    assert [m["address_ok"] for m in out["mdns_tls_connect"]] == [True, False]
    assert not any(c[0] in {"connect", "pair"} for c in phone.calls)


def test_cli_trust_wireless_and_connect_flags(env):
    import argparse
    setup, _run = env["ctx"].cli["android-pilot"]
    ap = argparse.ArgumentParser()
    setup(ap)
    a = ap.parse_args(["trust", "--wireless"])
    assert a.pilot_cmd == "trust" and a.wireless is True and a.serial == ""
    a = ap.parse_args(["connect", "--address", WIP])
    assert a.pilot_cmd == "connect" and a.address == WIP
    assert env["core"].DEFAULTS["allow_wireless"] is False


# ------------------------------------------------------------------ adb path resolution


def _fake_adb(d, name="adb"):
    d.mkdir(parents=True, exist_ok=True)
    f = d / name
    f.write_text("#!/bin/sh\n")
    os.chmod(f, 0o755)
    return f


@pytest.fixture()
def adb_paths(env, tmp_path, monkeypatch):
    core = env["core"]
    win = _fake_adb(tmp_path / "mnt/c/Users/alice/AppData/Local/Android/Sdk/platform-tools", "adb.exe")
    monkeypatch.setattr(core, "WINDOWS_SDK_ADB_GLOB",
                        str(tmp_path / "mnt/c/Users/*/AppData/Local/Android/Sdk/platform-tools/adb.exe"))
    monkeypatch.setattr(core, "_which_adb", lambda: None)
    return {"core": core, "win": win, "tmp": tmp_path, "mp": monkeypatch}


def test_adb_path_setting_wins_and_is_the_only_candidate(adb_paths):
    core, tmp = adb_paths["core"], adb_paths["tmp"]
    mine = _fake_adb(tmp / "custom/platform-tools")
    core.SETTINGS["adb_path"] = str(mine)
    path, checked = core.discover_adb()
    assert path == str(mine) and [c["source"] for c in checked] == ["adb_path"]
    core.SETTINGS["adb_path"] = str(tmp / "nope/platform-tools/adb")
    assert core.discover_adb()[0] is None  # a wrong explicit path never falls back silently


def test_adb_on_path_preferred_and_symlink_resolved(adb_paths):
    core, tmp, mp = adb_paths["core"], adb_paths["tmp"], adb_paths["mp"]
    real = _fake_adb(tmp / "usr/lib/android-sdk/platform-tools")  # e.g. Debian apt / Homebrew layout
    link = tmp / "usr/bin/adb"
    link.parent.mkdir(parents=True)
    link.symlink_to(real)
    mp.setattr(core, "_which_adb", lambda: str(link))
    path, checked = core.discover_adb()
    assert path == str(real) and checked[0]["source"] == "PATH" and checked[0]["found_as"] == str(link)


def test_windows_sdk_adb_exe_used_when_not_on_path(adb_paths):
    core = adb_paths["core"]
    path, checked = core.discover_adb()
    assert path == str(adb_paths["win"]) and checked[-1]["source"] == "windows_sdk"


def test_untrusted_path_adb_falls_through_to_windows_sdk(adb_paths):
    core, tmp, mp = adb_paths["core"], adb_paths["tmp"], adb_paths["mp"]
    stray = _fake_adb(tmp / "home/u/bin")  # not platform-tools, not a system bin dir
    mp.setattr(core, "_which_adb", lambda: str(stray))
    path, checked = core.discover_adb()
    assert checked[0]["ok"] is False and "platform-tools" in checked[0]["detail"]
    assert path == str(adb_paths["win"])


def test_adb_not_found_message_everywhere(adb_paths, capsys):
    import argparse
    core = adb_paths["core"]
    adb_paths["win"].unlink()
    assert core.discover_adb() == (None, [])
    msg = core.ADB_NOT_FOUND
    for needle in ("Install", "developer.android.com/tools/releases/platform-tools", "apt install adb",
                   "brew install android-platform-tools", "winget install Google.PlatformTools", "adb version",
                   "adb_path"):
        assert needle in msg
    assert core.op_discover()["error"] == msg
    assert core.Handler._default_adb() is None
    from importlib import import_module
    cli = import_module(PKG.__name__ + ".cli")
    ap = argparse.ArgumentParser()
    cli.setup(ap)
    rc = cli.run(ap.parse_args(["trust", "--serial", SERIAL]))
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["error"] == msg and out["ok"] is False


def test_handler_reports_adb_missing_with_install_hint(env):
    core = env["core"]
    arm(env)
    h = core.Handler(adb_factory=lambda: None, identity=lambda: (True, "x", "ok"), sleep=lambda s: None)
    turn(core)
    r = call(h, {"action": "tap", "x": 1, "y": 1})
    assert r["code"] == "adb_missing" and r["error"] == core.ADB_NOT_FOUND


# ------------------------------------------------------------------ public-release hardening (0.1.1)


@pytest.mark.parametrize("owner", ["", "   ", "not-a-number"])
def test_unset_owner_denies_every_telegram_sender(env, owner):
    import contextvars
    core = env["core"]
    core.SETTINGS["owner_telegram_id"] = owner

    def run():
        _bind(platform="telegram", chat_id=OWNER, chat_type="dm", user_id=OWNER)
        return core.caller_identity()
    allowed, kind, reason = contextvars.copy_context().run(run)
    assert allowed is False and "owner_telegram_id" in reason


def test_default_config_denies_telegram(env):
    import contextvars
    core = env["core"]
    core.configure(None)  # pure public defaults
    assert core.SETTINGS["owner_telegram_id"] == ""

    def run():
        _bind(platform="telegram", chat_id=OWNER, chat_type="dm", user_id=OWNER)
        return core.caller_identity()
    assert contextvars.copy_context().run(run)[0] is False


@pytest.mark.parametrize("var", ["HERMES_INTERACTIVE", "HERMES_EXEC_ASK", "HERMES_SESSION_ID", "HERMES_SESSION_KEY",
                                 "HERMES_GATEWAY_SESSION", "HERMES_SINGLE_QUERY_SESSION"])
def test_operator_commands_refuse_agent_terminal_children(env, monkeypatch, var):
    """An agent running `hermes android-pilot arm/trust/connect` via its terminal tool inherits these markers."""
    core = env["core"]
    monkeypatch.setattr(sys, "stdin", type("T", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(sys, "stdout", type("T", (), {"isatty": lambda self: True, "write": lambda s, x: len(x),
                                                       "flush": lambda s: None})())
    monkeypatch.setenv(var, "1")
    for res in (core.op_arm(5, env["adb"]), core.op_trust(SERIAL, env["adb"]), core.op_connect(env["adb"])):
        assert res["ok"] is False and var in res["error"]
    assert not core.is_armed()


# ------------------------------------------------------------------ 0.2.0: unlimited steps + screen recording


def test_unlimited_per_turn_allows_many_gestures_but_still_needs_a_turn(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    core.SETTINGS["unlimited_per_turn"] = True
    try:
        arm(env)
        turn(core)
        for i in range(12):
            r = call(h, {"action": "tap", "x": 10 + i, "y": 20})
            assert r["ok"], r
        for _ in range(5):
            assert "image_url" in json.dumps(h({"action": "screenshot"}, session_id="s1"))
        assert len(phone.inputs()) == 12
        assert call(h, {"action": "tap", "x": 1, "y": 1}, sid="never-opened")["code"] == "step_limit"
    finally:
        core.SETTINGS["unlimited_per_turn"] = False


def test_default_budget_unchanged(env):
    core = env["core"]
    assert core.DEFAULTS["unlimited_per_turn"] is False and core.DEFAULTS["gestures_per_turn"] == 1


def test_max_actions_per_arm_can_be_raised(env):
    core = env["core"]
    core.SETTINGS["max_actions_per_arm"] = 5000
    try:
        arm(env)
        assert core.load_arm(core.time.time())["max_actions"] == 5000
    finally:
        core.SETTINGS["max_actions_per_arm"] = 120


def _wait_spawn(phone, n=1):
    import time as _t
    for _ in range(400):
        if len(phone.spawned) >= n:
            return phone.spawned[n - 1]
        _t.sleep(0.01)
    raise AssertionError("recorder thread did not spawn screenrecord")


def _rec_paths(env):
    d = env["home"] / "android-pilot" / "recordings"
    return sorted(d.glob("*.mp4")) if d.exists() else []


def test_record_start_and_stop_saves_private_mp4(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    turn(core)
    r = call(h, {"action": "record_start", "seconds": 60})
    assert r["ok"] and r["code"] == "recording", r
    sp = _wait_spawn(phone)
    assert sp[:4] == ["-s", SERIAL, "shell", "screenrecord"]
    assert sp[4:8] == ["--time-limit", "60", "--bit-rate", "2000000"]
    assert core._REMOTE_RE.match(sp[8])
    # gestures keep working while recording (recording is not a held lock)
    assert call(h, {"action": "record_start", "seconds": 10})["code"] == "already_recording"
    turn(core, turn_id="t2")
    assert call(h, {"action": "tap", "x": 5, "y": 5})["ok"]
    turn(core, turn_id="t3")
    r = call(h, {"action": "record_stop"})
    assert r["ok"] and r["code"] == "saved", r
    p = Path(r["path"])
    assert p.read_bytes() == phone.mp4 and p.parent.name == "recordings"
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    assert r["media"] == f"MEDIA:{p}"
    assert phone.removed == [sp[8]]
    assert ["-s", SERIAL, "shell", "pkill", "-INT", "-x", "screenrecord"] in phone.calls
    assert call(h, {"action": "record_stop"})["code"] == "not_recording"


@pytest.mark.parametrize("secs", [0, 901, "30", True])
def test_record_seconds_bounds(env, secs):
    core, h = env["core"], env["h"]
    arm(env)
    turn(core)
    assert call(h, {"action": "record_start", "seconds": secs})["code"] == "invalid_args"
    assert env["phone"].spawned == []


def test_record_refused_unarmed_and_on_sensitive_screen(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    turn(core)
    assert call(h, {"action": "record_start", "seconds": 10})["code"] == "not_armed"
    arm(env)
    phone.pkg = "com.whatsapp"
    assert call(h, {"action": "record_start", "seconds": 10})["code"] == "sensitive_screen"
    assert phone.spawned == []


def test_gesture_into_sensitive_app_discards_recording(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    core.SETTINGS["unlimited_per_turn"] = True
    try:
        arm(env)
        turn(core)
        assert call(h, {"action": "record_start", "seconds": 30})["ok"]
        remote = _wait_spawn(phone)[8]
        phone.after_gesture_pkg = "com.bca.mobile"
        r = call(h, {"action": "tap", "x": 5, "y": 5})
        assert r["ok"] and r["recording"] == "discarded"
        assert phone.removed == [remote] and _rec_paths(env) == []
        assert core._REC == {}
    finally:
        core.SETTINGS["unlimited_per_turn"] = False


def test_disarm_stops_and_discards_recording(env):
    core, h, phone = env["core"], env["h"], env["phone"]
    arm(env)
    turn(core)
    assert call(h, {"action": "record_start", "seconds": 30})["ok"]
    _wait_spawn(phone)
    r = call(h, {"action": "disarm"})
    assert r["ok"] and r["recording"] == "discarded"
    assert core._REC == {} and len(phone.removed) == 1


def test_record_stop_after_expiry_still_saves(env):
    core, h = env["core"], env["h"]
    arm(env)
    turn(core)
    assert call(h, {"action": "record_start", "seconds": 30})["ok"]
    core.arm_path().unlink()  # arm window ended
    assert env["ctx"].tools["android_pilot"]["check_fn"]() is True  # still visible to collect the file
    r = call(h, {"action": "record_stop"})
    assert r["code"] == "saved" and Path(r["path"]).exists()
    assert env["ctx"].tools["android_pilot"]["check_fn"]() is False


@pytest.mark.parametrize("argv", [
    ["-s", SERIAL, "shell", "screenrecord", "--time-limit", "60", "--bit-rate", "2000000", "/sdcard/x.mp4"],
    ["-s", SERIAL, "shell", "screenrecord", "--time-limit", "181", "--bit-rate", "2000000",
     "/sdcard/Download/.hermes-ap-0123456789abcdef.mp4"],
    ["-s", SERIAL, "shell", "screenrecord", "--time-limit", "60", "--bit-rate", "5000000",
     "/sdcard/Download/.hermes-ap-0123456789abcdef.mp4"],
    ["-s", SERIAL, "exec-out", "cat", "/sdcard/DCIM/a.jpg"],
    ["-s", SERIAL, "shell", "rm", "-f", "/sdcard/Download/*"],
    ["-s", SERIAL, "shell", "pkill", "-9", "system_server"],
])
def test_record_argv_allowlist_refuses(env, argv):
    assert env["core"].validate_argv(argv) is False


class _Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def _sync_handler(env, clock):
    core = env["core"]
    return core.Handler(adb_factory=lambda: env["adb"], identity=lambda: (True, "telegram_owner_dm", "ok"),
                        clock=clock, sleep=clock.sleep, thread_starter=lambda fn: fn())


def test_bitrate_keeps_15_minutes_under_telegram_limit(env):
    core = env["core"]
    assert core.rec_bitrate(60) == 2_000_000 and core.rec_bitrate(900) == 400_000
    assert core.rec_bitrate(900) * 900 / 8 <= 45_000_000


def test_900_seconds_chains_five_segments_and_joins(env, monkeypatch):
    core, phone = env["core"], env["phone"]
    clock = _Clock()
    monkeypatch.setattr(core.time, "time", clock)
    h = _sync_handler(env, clock)

    class Done(FakeProc):
        def poll(self):
            return 0

    def spawn(argv):
        phone.spawned.append(list(argv))
        clock.t += int(argv[5])  # the device segment runs for its full time limit
        return Done()

    env["adb"].spawner = spawn
    joined = {}
    monkeypatch.setattr(core, "concat_mp4", lambda parts: joined.setdefault("n", len(parts)) and b"".join(parts))
    arm(env)
    turn(core)
    r = call(h, {"action": "record_start", "seconds": 900})
    assert r["ok"] and r["bitrate"] == 400_000
    assert [a[5] for a in phone.spawned] == ["180"] * 5 and all(a[7] == "400000" for a in phone.spawned)
    assert len({a[8] for a in phone.spawned}) == 5
    r = call(h, {"action": "record_stop"})
    assert r["code"] == "saved" and r["segments"] == 5 and joined["n"] == 5
    assert sorted(phone.removed) == sorted(a[8] for a in phone.spawned)


def test_watchdog_discards_when_owner_opens_sensitive_app(env, monkeypatch):
    core, phone = env["core"], env["phone"]
    clock = _Clock()
    monkeypatch.setattr(core.time, "time", clock)
    h = _sync_handler(env, clock)

    class Running(FakeProc):
        def poll(self):
            if clock.t > 1_800_000_010:
                phone.pkg = "com.whatsapp"  # owner opens WhatsApp by hand mid-recording
            return 0 if self.done else None

    env["adb"].spawner = lambda argv: (phone.spawned.append(list(argv)), Running())[1]
    arm(env)
    turn(core)
    assert call(h, {"action": "record_start", "seconds": 120})["ok"]
    r = call(h, {"action": "record_stop"})
    assert r["code"] == "discarded" and r["reason"] == "sensitive_screen"
    assert phone.removed == [phone.spawned[0][8]] and _rec_paths(env) == []


def test_concat_mp4_single_part_passthrough(env):
    assert env["core"].concat_mp4([b"abc"]) == b"abc"
