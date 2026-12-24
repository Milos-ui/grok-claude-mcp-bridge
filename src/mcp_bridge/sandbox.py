"""Path sandboxing, secret-filename blocking, backups, and read-only SQLite authorizer."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import sqlite3
import time
from pathlib import Path

from .config import Settings
from .redact import Redactor

FORBIDDEN_NAME = re.compile(
    r"(^\.|\.(?:key|pem|p12|pfx|gpg|kdbx|ovpn)$|secret|token|cookie|passw|credential|private_key|^id_(?:rsa|dsa|ecdsa|ed25519)|^\.?(?:netrc|npmrc|pypirc)$|(?:^|[_.-])env(?:$|[_.-])|^config\.json$|^state\.json$|storage_?state)",
    re.I,
)
SKIP_DIRS = frozenset({"node_modules", "__pycache__", "venv", ".venv", ".git"})
DB_SECRET_NAME = re.compile(r"token|secret|passw|cookie|^headers?$|^sessions?$|api_?key|^auth", re.I)


class SandboxError(ValueError):
    """Raised when a requested path or query violates sandbox rules."""


class FileSandbox:
    def __init__(self, settings: Settings, redactor: Redactor):
        self.settings = settings
        self.redactor = redactor
        self.root = settings.workspace_root.resolve()

    def resolve(self, rel_path: str, *, write: bool = False) -> Path:
        raw = str(rel_path).strip().lstrip("/")
        if "\0" in raw:
            raise SandboxError("Invalid path")
        try:
            target = (self.root / raw).resolve()
        except (OSError, RuntimeError) as exc:
            raise SandboxError("Invalid path") from exc
        if not target.is_relative_to(self.root):
            raise SandboxError("Path escapes workspace root")
        parts = target.relative_to(self.root).parts
        allowed = self.settings.write_dirs if write else tuple(dict.fromkeys(self.settings.read_dirs + self.settings.write_dirs))
        if not parts or parts[0] not in allowed:
            mode = "Writable" if write else "Readable"
            raise SandboxError(f"Directory not allowed. {mode}: {', '.join(allowed)}")
        if any(FORBIDDEN_NAME.search(part) for part in parts) or any(part in SKIP_DIRS for part in parts):
            raise SandboxError("Blocked filename (hidden file or credential-like name)")
        data = self.settings.data_dir.resolve()
        if target == data or target.is_relative_to(data):
            raise SandboxError("Bridge data directory is not accessible")
        # Symlinks that point at a blocked name are caught because resolve() follows them,
        # and the resolved parts are checked above. A symlink leaving the root fails the root check.
        return target

    def list_dir(self, rel_path: str = "") -> str:
        if not rel_path.strip("/ "):
            readable = tuple(dict.fromkeys(self.settings.read_dirs + self.settings.write_dirs))
            return f"Readable: {', '.join(readable)}\nWritable: {', '.join(self.settings.write_dirs)}"
        target = self.resolve(rel_path, write=False)
        if not target.is_dir():
            raise SandboxError("Not a directory")
        rows: list[str] = []
        for entry in sorted(target.iterdir(), key=lambda p: (p.is_file(), p.name.lower())):
            if FORBIDDEN_NAME.search(entry.name) or entry.name in SKIP_DIRS:
                continue
            if entry.is_symlink():
                continue
            try:
                if entry.is_dir():
                    rows.append(entry.name + "/")
                else:
                    st = entry.stat()
                    ts = dt.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
                    rows.append(f"{entry.name}  ({st.st_size:,} B, {ts})")
            except OSError:
                continue
        return "\n".join(rows[:500]) or "(empty)"

    def read_text(self, rel_path: str, start_line: int = 1, max_lines: int = 400) -> str:
        target = self.resolve(rel_path, write=False)
        if not target.is_file():
            raise SandboxError("File not found")
        if not target.is_file() or target.is_symlink():
            raise SandboxError("Not a regular file")
        if target.stat().st_size > self.settings.max_file_bytes:
            raise SandboxError(f"File exceeds size limit ({self.settings.max_file_bytes:,} B)")
        data = target.read_bytes()
        if b"\0" in data[:4000]:
            raise SandboxError("Binary file is not supported by read_file")
        lines = self.redactor(data.decode("utf-8", "replace")).splitlines()
        a = max(1, start_line)
        n = max(1, min(max_lines, 1500))
        header = f"{target.relative_to(self.root)} | lines {a}-{min(len(lines), a + n - 1)} of {len(lines)}"
        return header + "\n" + "\n".join(lines[a - 1 : a - 1 + n])[:120_000]

    def search_files(self, query: str, rel_dir: str = "", names_only: bool = False) -> str:
        q = query.strip().lower()
        if not q:
            raise SandboxError("Query must not be empty")
        if rel_dir.strip("/ "):
            roots = [self.resolve(rel_dir)]
        else:
            names = dict.fromkeys(self.settings.read_dirs + self.settings.write_dirs)
            roots = []
            for d in names:
                try:
                    rd = self.resolve(d)
                except SandboxError:
                    continue
                if rd.is_dir():
                    roots.append(rd)
        hits: list[str] = []
        deadline = time.monotonic() + 15.0
        for base in roots:
            for walk_root, dirs, files in os.walk(base):
                dirs[:] = [
                    d for d in dirs
                    if not FORBIDDEN_NAME.search(d) and d not in SKIP_DIRS and not (Path(walk_root) / d).is_symlink()
                ]
                for fname in files:
                    if len(hits) >= 80 or time.monotonic() > deadline:
                        return "\n".join(hits) + "\n(truncated)"
                    if FORBIDDEN_NAME.search(fname):
                        continue
                    p = Path(walk_root) / fname
                    if p.is_symlink() or not p.is_file():
                        continue
                    rel = str(p.relative_to(self.root))
                    if q in self.redactor(fname).lower():
                        hits.append(self.redactor(rel))
                    if names_only or p.suffix.lower() not in self.settings.writable_extensions:
                        continue
                    try:
                        if p.stat().st_size < 1_500_000:
                            for idx, line in enumerate(p.read_text("utf-8", "replace").splitlines(), 1):
                                # match against the redacted line so search cannot be used to guess masked values
                                red = self.redactor(line.strip())
                                if q in red.lower():
                                    hits.append(f"{self.redactor(rel)}:{idx}: {red[:200]}")
                                    break
                    except OSError:
                        continue
        return "\n".join(hits) or "no matches"

    def _backup(self, target: Path) -> None:
        if target.exists():
            if not target.is_file():
                raise SandboxError("Target is not a regular file")
            self.settings.backup_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.settings.backup_dir, 0o700)
            stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
            slug = "__".join(target.relative_to(self.root).parts)[-150:]
            fd = os.open(self.settings.backup_dir / f"{stamp}_{slug}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(target.read_bytes())

    @staticmethod
    def _atomic_write(target: Path, content: str) -> None:
        tmp = target.with_name(f".{target.name}.bridge-tmp")
        tmp.write_text(content, "utf-8")
        os.replace(tmp, target)

    def _check_marker(self, target: Path, content: str) -> None:
        from .redact import MASK
        if MASK in content and not (target.exists() and MASK in target.read_text("utf-8", "replace")):
            raise SandboxError(f"Content contains '{MASK}'. Do not write back redacted output; use replace_text for partial edits.")

    def _validate_write_target(self, rel_path: str) -> Path:
        target = self.resolve(rel_path, write=True)
        if target.suffix.lower() not in self.settings.writable_extensions:
            raise SandboxError(f"File extension '{target.suffix}' is not writable")
        if target.name.lower() in {n.lower() for n in self.settings.protected_filenames}:
            raise SandboxError(f"Protected file '{target.name}' cannot be modified via MCP")
        return target

    def write_text(self, rel_path: str, content: str) -> str:
        if len(content.encode("utf-8")) > 1_000_000:
            raise SandboxError("Content exceeds 1 MB write limit")
        target = self._validate_write_target(rel_path)
        self._check_marker(target, content)
        self._backup(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        self._atomic_write(target, content)
        return f"saved: {target.relative_to(self.root)} ({len(content)} chars)"

    def replace_text(self, rel_path: str, old: str, new: str) -> str:
        if not old:
            raise SandboxError("'old' text must not be empty")
        target = self._validate_write_target(rel_path)
        if not target.is_file():
            raise SandboxError("File not found")
        if target.stat().st_size > self.settings.max_file_bytes:
            raise SandboxError("File too large to edit")
        try:
            text = target.read_text("utf-8")
        except UnicodeDecodeError as exc:
            raise SandboxError("File is not valid UTF-8 text") from exc
        count = text.count(old)
        if count != 1:
            raise SandboxError(f"Expected exactly 1 occurrence of 'old', found {count}")
        updated = text.replace(old, new, 1)
        self._check_marker(target, updated)
        self._backup(target)
        self._atomic_write(target, updated)
        return f"updated: {target.relative_to(self.root)}"

    def query_sqlite(self, rel_path: str, sql: str = "") -> str:
        target = self.resolve(rel_path, write=False)
        if target.suffix.lower() not in (".db", ".sqlite", ".sqlite3") or not target.is_file():
            raise SandboxError("Not a SQLite database file (.db, .sqlite, .sqlite3)")
        conn = sqlite3.connect(f"file:{target}?mode=ro", uri=True, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            if not sql.strip():
                tables = [
                    r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                    if not DB_SECRET_NAME.search(r[0])
                ]
                out = []
                for name in tables:
                    cols = [
                        c[1] for c in conn.execute(f'PRAGMA table_info("{name}")').fetchall()
                        if not DB_SECRET_NAME.search(c[1])
                    ]
                    out.append(f"{name}: {', '.join(cols)}")
                return "\n".join(out) or "(no readable tables)"

            deadline = time.monotonic() + 10.0

            def authorizer(action: int, arg1: str | None, arg2: str | None, _db: str | None, _tr: str | None) -> int:
                if action == sqlite3.SQLITE_READ:
                    if DB_SECRET_NAME.search(arg1 or "") or DB_SECRET_NAME.search(arg2 or ""):
                        return sqlite3.SQLITE_DENY
                    return sqlite3.SQLITE_OK
                if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_RECURSIVE):
                    return sqlite3.SQLITE_OK
                if action == sqlite3.SQLITE_FUNCTION:
                    return sqlite3.SQLITE_DENY if (arg2 or "").lower() == "load_extension" else sqlite3.SQLITE_OK
                return sqlite3.SQLITE_DENY

            conn.set_progress_handler(lambda: time.monotonic() > deadline, 20_000)
            conn.set_authorizer(authorizer)
            try:
                rows = conn.execute(sql).fetchmany(200)
            except sqlite3.Error as exc:
                raise SandboxError(f"Query rejected: {exc}") from exc
            return self.redactor(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=1, default=str))[:110_000]
        finally:
            conn.close()
