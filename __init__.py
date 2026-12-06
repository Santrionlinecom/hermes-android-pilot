"""android-pilot (Android Pilot): owner-only, armed, one-step UI control of one pinned Android device over USB ADB."""

__version__ = "0.2.1"


def register(ctx):
    # Relative imports stay inside register() so pytest can import the repo root safely.
    from . import core
    from . import cli

    core.configure(getattr(ctx, "get_config", None))
    handler = core.Handler()
    ctx.register_tool(
        name="android_pilot",
        toolset="android_pilot",
        schema=core.SCHEMA,
        handler=handler,
        check_fn=core.tool_visible,  # invisible while unarmed (unless a recording must be collected)
        description=core.SCHEMA["description"],
        emoji="📱",
    )
    ctx.register_hook("pre_llm_call", core.on_pre_llm_call)
    ctx.register_cli_command(
        name="android-pilot",
        help="Pin, arm, disarm or revoke the owner's Android device for the android_pilot tool",
        setup_fn=cli.setup,
        handler_fn=cli.run,
        description="Owner-only local controls for Android Pilot (unarmed by default).",
    )
