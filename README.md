# grok-claude-mcp-bridge

A small, generic **MCP server** that lets a remote AI client (for example **Grok** via a custom connector) work with *selected* folders of a workspace, while a second CLI agent (for example **Claude Code**) can be asked for a second opinion. Everything the bridge returns passes through a **secret filter**, and every file access is confined to a **sandbox**.

It is a cleaned-up, generalized template inspired by a private bridge I run on my own server. All host names, paths and project-specific tools were removed; everything is configured through environment variables.

## Features

- **Sandboxed file tools**: `list_dir`, `read_file`, `search_files`, `query_database` (read-only SQLite), `write_file`, `replace_text`.
- **Allow-lists**: separate readable and writable top-level directories, writable file extensions, protected rule files (e.g. `AGENTS.md`, `CLAUDE.md`).
- **Secret filtering**: pattern rules for common token formats (API keys, JWTs, bearer tokens, private-key blocks, `password = ...` assignments) plus optional exact matching of *known* secret values loaded from files you name.
- **Automatic backups** before every overwrite (private file permissions), atomic writes, and a refusal to write back output that contains `[redacted]`.
- **Message inbox** (`send_message`, `read_messages`) shared between agents through SQLite.
- **Optional CLI-agent bridge** (`ask_agent`, `job_result`): jobs are queued and executed by a separate worker process with a fixed command, no shell, and a daily limit. Disabled by default.
- **Bearer-token auth**: only the SHA-256 hash of the token is stored; comparison is constant-time. Failed attempts and request rate are limited. DNS-rebinding protection is on.
- The MCP server itself **never executes commands**.

## Architecture

```mermaid
flowchart LR
    G["Remote MCP client<br/>(e.g. Grok connector)"] -- "HTTPS + Bearer token" --> P["TLS reverse proxy<br/>(optional)"]
    P --> A["Auth middleware<br/>token hash check, rate limits"]
    A --> M["MCP server<br/>(streamable HTTP)"]
    M --> S["File sandbox<br/>allow-lists, hidden/secret names,<br/>symlink + traversal checks"]
    S --> R["Secret filter<br/>patterns + known values"]
    R --> M
    S --> W[("Workspace<br/>notes / projects / shared")]
    S -. "backup before overwrite" .-> B[("data/backups")]
    M <--> I[("SQLite<br/>inbox, jobs, audit log")]
    K["Worker process"] -- "claims jobs" --> I
    K -- "fixed command, no shell" --> C["CLI agent<br/>(e.g. Claude Code, optional)"]
```

## Quickstart

```bash
git clone https://github.com/Milos-ui/grok-claude-mcp-bridge
cd grok-claude-mcp-bridge
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

cp -r examples/workspace ./workspace
cp .env.example .env
python -m mcp_bridge.server --hash-token   # prints a token and its SHA-256 (clear the terminal/history afterwards)
# put the SHA-256 into BRIDGE_TOKEN_SHA256 in .env, keep the token private

set -a && . ./.env && set +a
mcp-bridge                 # serves http://127.0.0.1:8792/mcp
# optional, in a second terminal (only if BRIDGE_AGENT_ENABLED=1):
mcp-bridge-worker
```

Check it:

```bash
TOKEN="<your token>"
curl -s -X POST http://127.0.0.1:8792/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/json, text/event-stream" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
# The server runs in stateless mode, so tools/list works without a prior initialize.
```

To use it from a remote client, put a TLS reverse proxy (Caddy, nginx, ...) in front, set `BRIDGE_PUBLIC_HOST` to the public host name and add the connector with the header `Authorization: Bearer <token>`.

## Tools

| Tool | Kind | Description |
|---|---|---|
| `list_dir` | read | List an allowed directory; empty path shows the allow-lists |
| `read_file` | read | Read a text file (paged by line), secrets redacted |
| `search_files` | read | Search names and text content, secrets redacted |
| `query_database` | read | Read-only SQLite: schema or one SELECT (max 200 rows); secret-looking tables/columns blocked |
| `write_file` | write | Create/replace a file in a writable directory, with backup |
| `replace_text` | write | Replace a passage that occurs exactly once, with backup |
| `send_message` / `read_messages` | inbox | Shared message inbox between agents |
| `ask_agent` / `job_result` | agent | Ask the optional CLI agent; poll long jobs |

## Security model

1. **Authentication**: random bearer token; the server stores only its SHA-256 and refuses to start without one. Missing/wrong tokens get 401; repeated failures trigger 429.
2. **Sandbox**: paths are resolved (symlinks followed) and must stay inside `BRIDGE_WORKSPACE_ROOT` and inside an allowed top-level directory. Hidden files/directories and names that look like credentials (`*.pem`, `*token*`, `*secret*`, `env`, `config.json`, ...) are blocked, including when reached through a symlink or during search. Symlinks are skipped in listings and searches.
3. **Least privilege for writes**: writes only in `BRIDGE_WRITE_DIRS`, only allowed extensions, never protected rule files, size limits, and a backup of the previous version.
4. **Output filtering**: every text result is passed through the secret filter, and search matches against the already redacted text so masked values cannot be guessed by probing. Known secret values are loaded once at startup; restart after rotating secrets. Filtering is best-effort: it catches common formats and known values, not every possible secret. Do not put secrets into shared folders in the first place.
5. **No command execution** in the MCP server itself. The optional worker runs one configured CLI agent with fixed arguments, without a shell, and the remote client cannot change them. Note that the CLI agent itself may have its own file or shell permissions: run the worker as a restricted user, limit the agent's tools, and treat file contents and messages as untrusted input (prompt injection). Agent answers pass through the secret filter.
6. **Audit log** of tool calls in SQLite.

Also isolate the process at OS level (separate user, systemd `ProtectSystem`/`BindReadOnlyPaths`, container). The sandbox is one layer, not the only one.

## How I use Grok / Builder Feedback

I built the original bridge so that Grok, which I use a lot from my phone, can look at project files on my own server and talk to Claude, which does most of the building there. What works well:

- Grok handles multi-step tool use reliably when tools have clear descriptions and return plain text.
- Splitting "read files" (MCP server) from "do actions" (separate worker with a fixed job list) kept the exposed surface small.

Feedback from real use:

- **Secret filtering needed iteration.** Early on, a filter based only on token *patterns* missed passwords that were just ordinary words. Adding exact matching against known secret values closed that gap. A "known values" option is included in this template for that reason.
- **Remote connector setup** would be easier with clearer docs on which transport and auth header combinations custom connectors accept, and with a built-in way to test a connector end to end.
- **Agent-to-agent messaging** is pull-based: the other side only sees new messages when it is asked to look. A documented webhook/notification option for MCP servers would make two-assistant workflows much smoother.
- Long-running tool calls need a job/polling pattern (`ask_agent` → `job_result`); guidance on recommended timeouts for remote MCP tools would help.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

Requires Python 3.10+ and `mcp` 1.x (pinned `mcp<2` because the 2.x SDK renamed the FastMCP API).

## License

MIT, see [LICENSE](LICENSE).
