"""Optional CLI-agent bridge (e.g. Claude Code in print mode).

The worker process picks up queued ask_agent jobs and runs a *fixed* command
without a shell. The remote MCP client never supplies command-line arguments.
Disabled unless BRIDGE_AGENT_ENABLED=1.
"""
from __future__ import annotations

import subprocess
import time

from .config import Settings
from .redact import Redactor
from .store import Store


def run_agent(settings: Settings, prompt: str, runner=subprocess.run) -> str:
    cmd = [
        settings.agent_command, "-p", "--model", settings.agent_model,
        "--tools", "", "--no-session-persistence",
        "--system-prompt", settings.agent_system_prompt,
    ]
    try:
        r = runner(cmd, input=prompt, capture_output=True, text=True, timeout=settings.agent_timeout_s)
    except FileNotFoundError:
        return "Agent CLI is not installed on this host."
    except subprocess.TimeoutExpired:
        return "Agent timed out."
    out = (r.stdout or "").strip()
    if r.returncode or not out:
        return "Agent did not answer. Try again later or use send_message."
    return out


def build_prompt(store: Store, message_id: int) -> str | None:
    rows = store.read(after_id=message_id - 1, limit=1, mark_read=False)
    msg = next((m for m in rows if m["id"] == message_id), None)
    if not msg:
        return None
    history = [m for m in store.read(after_id=0, limit=100, mark_read=False)
               if m["topic"] == msg["topic"] and m["id"] < message_id][-10:]
    lines = [f"[{m['ts']} UTC] {m['sender']}: {m['body'][:2500]}" for m in history]
    return (
        f"Time (UTC): {time.strftime('%Y-%m-%d %H:%M', time.gmtime())}\nTopic: {msg['topic']}\n\n"
        "Previous conversation:\n" + ("\n".join(lines) or "(none)") +
        f"\n\nNew message from {msg['sender']}:\n{msg['body']}"
    )


def _topic_of(store: Store, message_id: int) -> str:
    rows = store.read(after_id=message_id - 1, limit=1, mark_read=False)
    return next((m["topic"] for m in rows if m["id"] == message_id), "general")


def process_one(settings: Settings, store: Store, redactor: Redactor, runner=subprocess.run) -> bool:
    job = store.claim()
    if not job:
        return False
    try:
        if job["kind"] != "ask_agent":
            result = "unsupported job"
        elif not settings.agent_enabled:
            result = "Agent bridge is disabled (BRIDGE_AGENT_ENABLED=0)."
        else:
            mid = int(job["arg"])
            prompt = build_prompt(store, mid)
            if prompt is None:
                result = "message not found"
            else:
                answer = redactor(run_agent(settings, prompt, runner))
                store.post("agent", "client", _topic_of(store, mid), answer)
                result = answer
    except Exception as exc:  # keep the worker alive, never leak internals
        result = f"error: {type(exc).__name__}"
    store.finish(job["id"], result)
    return True


def worker_loop(settings: Settings, store: Store, redactor: Redactor, poll_s: float = 1.0) -> None:
    while True:
        if not process_one(settings, store, redactor):
            time.sleep(poll_s)
