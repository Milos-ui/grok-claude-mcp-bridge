"""Secret filtering for everything the bridge returns to a client.

Two layers:
1. Pattern rules for well-known token formats (API keys, JWTs, private key blocks, ...).
2. An optional list of *known* secret values loaded from files you name
   (``BRIDGE_KNOWN_SECRET_FILES``). Values are kept in memory only and never logged.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

MASK = "[redacted]"

PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{30,}"),
    re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"whsec_[A-Za-z0-9+/=_-]{10,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_\w{20,}"),
    re.compile(r"xox[a-z]-[\w-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    re.compile(r"(?i)(?<=bearer)\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}"),
    # key = "value" / password: value  (keeps the key name, masks the value)
    re.compile(
        r"(?i)([\w-]*(?:pass(?:wort|word|wd|phrase)?|kennwort|api[_ -]?key|secret|token|credential|private[_ -]?key|access[_ -]?key)[\w-]*[\"']?\s*[:=]\s*)"
        r"(?:\"([^\"\n]{4,})\"|'([^'\n]{4,})'|([^\s\"',]{6,}))"
    ),
]


def _mask_assignment(m: re.Match[str]) -> str:
    if m.group(2) is not None:
        return f'{m.group(1)}"{MASK}"'
    if m.group(3) is not None:
        return f"{m.group(1)}'{MASK}'"
    return f"{m.group(1)}{MASK}"


def load_known_secrets(files: list[Path], min_len: int = 8) -> frozenset[str]:
    """Collect secret *values* from env-style files (``KEY=value``) or one value per line.

    Unreadable files are skipped. Values shorter than ``min_len`` are ignored to avoid
    masking ordinary words.
    """
    out: set[str] = set()
    for f in files:
        try:
            text = Path(f).read_text("utf-8", "replace")
        except OSError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            value = line.split("=", 1)[1] if "=" in line else line
            value = value.strip().strip("\"'")
            if len(value) >= min_len:
                out.add(value)
    return frozenset(out)


class Redactor:
    def __init__(self, known: frozenset[str] | set[str] = frozenset()):
        self.known = sorted((k for k in known if k), key=len, reverse=True)

    def __call__(self, text: str) -> str:
        if not text:
            return text
        for value in self.known:
            text = text.replace(value, MASK)
            escaped = json.dumps(value)[1:-1]
            if escaped != value:
                text = text.replace(escaped, MASK)
        for i, pat in enumerate(PATTERNS):
            text = pat.sub(_mask_assignment if i == len(PATTERNS) - 1 else MASK, text)
        return text
