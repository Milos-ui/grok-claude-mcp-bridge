"""Worker process for queued agent jobs. Run separately from the MCP server."""
from __future__ import annotations

from .agent import worker_loop
from .config import Settings
from .redact import Redactor, load_known_secrets
from .store import Store


def main() -> None:
    settings = Settings.from_env()
    store = Store(settings.db_path)
    redactor = Redactor(load_known_secrets(list(settings.known_secret_files)))
    worker_loop(settings, store, redactor)


if __name__ == "__main__":
    main()
