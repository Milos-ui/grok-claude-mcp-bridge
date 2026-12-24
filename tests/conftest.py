import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_bridge.config import Settings  # noqa: E402


@pytest.fixture
def settings(tmp_path):
    root = tmp_path / "workspace"
    for d in ("notes", "projects", "shared"):
        (root / d).mkdir(parents=True)
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "leak.txt").write_text("outside content")
    (root / "notes" / "hello.md").write_text("# Hello\nnormal text\npassword = \"correct-horse-battery\"\n")
    (root / "notes" / ".env").write_text("API_KEY=should-not-be-readable\n")
    (root / "projects" / "token.txt").write_text("nope")
    (root / "projects" / "app.py").write_text("print('hello world')\n")
    return Settings(
        workspace_root=root,
        read_dirs=("notes", "projects"),
        write_dirs=("shared",),
        data_dir=tmp_path / "data",
    )
