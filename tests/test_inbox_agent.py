import dataclasses
import subprocess

from mcp_bridge import agent
from mcp_bridge.redact import MASK, Redactor
from mcp_bridge.store import Store


def test_inbox_roundtrip(settings):
    st = Store(settings.db_path)
    a = st.post("client", "peer", "demo", "hello")
    st.post("peer", "client", "demo", "hi back")
    rows = st.read(after_id=0)
    assert [r["id"] for r in rows] == [a, a + 1]
    assert [r["body"] for r in st.read(recipient="client")] == ["hi back"]


def test_daily_limit(settings):
    st = Store(settings.db_path)
    assert st.enqueue("ask_agent", "1", 2) is not None
    assert st.enqueue("ask_agent", "2", 2) is not None
    assert st.enqueue("ask_agent", "3", 2) is None


class FakeRun:
    def __init__(self, stdout="answer with " , rc=0):
        self.stdout, self.rc, self.calls = stdout, rc, []

    def __call__(self, cmd, **kw):
        self.calls.append((cmd, kw))
        return subprocess.CompletedProcess(cmd, self.rc, self.stdout, "")


def test_agent_disabled_by_default(settings):
    st = Store(settings.db_path)
    mid = st.post("client", "agent", "t", "q?")
    job = st.enqueue("ask_agent", str(mid), 10)
    fake = FakeRun()
    assert agent.process_one(settings, st, Redactor(), fake)
    assert "disabled" in st.job(job)["result"] and not fake.calls


def test_agent_job_runs_fixed_command_and_redacts(settings):
    s = dataclasses.replace(settings, agent_enabled=True)
    st = Store(s.db_path)
    mid = st.post("client", "agent", "t", "what is 2+2")
    job = st.enqueue("ask_agent", str(mid), 10)
    fake = FakeRun(stdout="4, key sk-" + "q" * 24)
    agent.process_one(s, st, Redactor(), fake)
    res = st.job(job)
    assert res["status"] == "done" and res["result"].startswith("4") and MASK in res["result"]
    cmd, kw = fake.calls[0]
    assert cmd[0] == "claude" and "--tools" in cmd and "shell" not in kw
    assert "what is 2+2" in kw["input"]
    assert any(m["sender"] == "agent" for m in st.read())
