import sqlite3

import pytest

from mcp_bridge.redact import MASK, Redactor
from mcp_bridge.sandbox import FileSandbox, SandboxError


@pytest.fixture
def sb(settings):
    return FileSandbox(settings, Redactor())


def test_read_redacts(sb):
    out = sb.read_text("notes/hello.md")
    assert "normal text" in out
    assert "correct-horse-battery" not in out and MASK in out


@pytest.mark.parametrize("path", [
    "../outside/leak.txt",
    "notes/../../outside/leak.txt",
    "/etc/passwd",
    "notes/.env",
    "projects/token.txt",
    "outside/leak.txt",
    "notes",  # top-level listing ok, but reading a dir as file fails separately
])
def test_blocked_reads(sb, path):
    if path == "notes":
        with pytest.raises(SandboxError):
            sb.read_text(path)
        return
    with pytest.raises(SandboxError):
        sb.read_text(path)


def test_symlink_escape_blocked(sb, settings):
    (settings.workspace_root / "notes" / "link.txt").symlink_to(settings.workspace_root.parent / "outside" / "leak.txt")
    with pytest.raises(SandboxError):
        sb.read_text("notes/link.txt")
    assert "link.txt" not in sb.list_dir("notes")


def test_symlink_to_hidden_file_blocked(sb, settings):
    (settings.workspace_root / "notes" / "alias.txt").symlink_to(settings.workspace_root / "notes" / ".env")
    with pytest.raises(SandboxError):
        sb.read_text("notes/alias.txt")


def test_listing_hides_secret_files(sb):
    listing = sb.list_dir("notes")
    assert "hello.md" in listing and ".env" not in listing
    assert ".env" not in sb.search_files("should-not-be-readable")


def test_search_redacts(sb):
    out = sb.search_files("password")
    assert "correct-horse-battery" not in out


def test_write_only_in_write_dirs_and_backup(sb, settings):
    with pytest.raises(SandboxError):
        sb.write_text("notes/new.md", "x")
    with pytest.raises(SandboxError):
        sb.write_text("shared/run.sh.exe", "x")
    with pytest.raises(SandboxError):
        sb.write_text("shared/../notes/x.md", "x")
    with pytest.raises(SandboxError):
        sb.write_text("shared/CLAUDE.md", "x")
    assert sb.write_text("shared/todo.md", "one two").startswith("saved")
    assert sb.replace_text("shared/todo.md", "two", "three") .startswith("updated")
    assert (settings.workspace_root / "shared" / "todo.md").read_text() == "one three"
    assert len(list(settings.backup_dir.iterdir())) == 1
    with pytest.raises(SandboxError):
        sb.replace_text("shared/todo.md", "e", "E")  # occurs twice


def test_sqlite_read_only(sb, settings):
    db = settings.workspace_root / "projects" / "data.db"
    c = sqlite3.connect(db)
    c.executescript("CREATE TABLE items(id INTEGER, name TEXT, api_token TEXT); INSERT INTO items VALUES (1, 'a', 'zzz');")
    c.commit(); c.close()
    schema = sb.query_sqlite("projects/data.db")
    assert "items: id, name" in schema and "api_token" not in schema
    assert '"name": "a"' in sb.query_sqlite("projects/data.db", "SELECT id, name FROM items")
    for bad in ["DELETE FROM items", "SELECT api_token FROM items", "ATTACH 'x' AS y", "PRAGMA table_info(items)",
                "SELECT load_extension('x')"]:
        with pytest.raises(SandboxError):
            sb.query_sqlite("projects/data.db", bad)
