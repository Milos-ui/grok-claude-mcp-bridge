import os

import pytest

from mcp_bridge.config import Settings
from mcp_bridge.redact import MASK, Redactor
from mcp_bridge.sandbox import FileSandbox, SandboxError


@pytest.fixture
def sb(settings):
    return FileSandbox(settings, Redactor())


def test_origins_split_by_comma(monkeypatch):
    monkeypatch.setenv("BRIDGE_ALLOWED_ORIGINS", "https://grok.com,https://x.ai")
    assert Settings.from_env().allowed_origins == ("https://grok.com", "https://x.ai")


def test_dir_names_validated(monkeypatch):
    monkeypatch.setenv("BRIDGE_READ_DIRS", "../etc")
    with pytest.raises(ValueError):
        Settings.from_env()


def test_search_cannot_probe_masked_values(sb):
    assert "correct-horse" not in sb.search_files("correct-horse")
    assert "password" in sb.search_files("password")


def test_redaction_patterns_extended():
    r = Redactor()
    assert "disk" + "-usage-report-2024-summary-xyz" == r("disk" + "-usage-report-2024-summary-xyz")
    assert "abcd1234efgh" not in r("AWS_SECRET_ACCESS_KEY=abcd1234efgh")
    assert "s3cret value" not in r('db_password = "s3cret value x"')
    assert "pw123" not in r("https://user:pw123" + "@" + "example.org/x")


def test_write_rejects_redaction_marker(sb):
    with pytest.raises(SandboxError):
        sb.write_text("shared/x.md", f"password = {MASK}")


def test_ssh_key_names_and_env_variants_blocked(sb, settings):
    for name in ("id_rsa", "my_env.txt"):
        (settings.workspace_root / "notes" / name).write_text("x")
        with pytest.raises(SandboxError):
            sb.read_text(f"notes/{name}")


def test_data_dir_inside_workspace_blocked(settings):
    import dataclasses
    data = settings.workspace_root / "notes" / "data"
    data.mkdir()
    (data / "log.txt").write_text("audit")
    s = dataclasses.replace(settings, data_dir=data)
    with pytest.raises(SandboxError):
        FileSandbox(s, Redactor()).read_text("notes/data/log.txt")


def test_top_level_symlink_not_searched(sb, settings):
    outside = settings.workspace_root.parent / "outside"
    (outside / "findme.txt").write_text("needle-outside")
    link = settings.workspace_root / "linked"
    link.symlink_to(outside)
    import dataclasses
    s = dataclasses.replace(settings, read_dirs=("notes", "linked"))
    assert "needle-outside" not in FileSandbox(s, Redactor()).search_files("needle-outside")


def test_fifo_is_not_read(sb, settings):
    fifo = settings.workspace_root / "notes" / "pipe.md"
    os.mkfifo(fifo)
    with pytest.raises(SandboxError):
        sb.read_text("notes/pipe.md")
    sb.search_files("anything")


def test_backup_permissions(sb, settings):
    sb.write_text("shared/a.md", "1")
    sb.write_text("shared/a.md", "2")
    files = list(settings.backup_dir.iterdir())
    assert files and (files[0].stat().st_mode & 0o777) == 0o600
