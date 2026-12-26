# Changelog

## 0.2.3 (2026-12-26)

A config file that exists but cannot be used is now reported instead of read as "no servers configured".

- `.mcp.json`, `~/.claude.json` or `~/.codex/config.toml` with a syntax error, a non-object top level, an unreadable byte sequence, or `mcpServers` / `mcp_servers` of the wrong type used to vanish silently: `servers` printed "No MCP servers configured" and `ls <label>` said "none found". Each now adds a `skipped:` line naming the file and the reason (also in `servers --json` under `skipped`).
- `"args": "-y pkg"` (a string, not a list) was split into characters and the server started as `x - y   p k g`. `args` must now be a list of strings (numbers are stringified); anything else skips that server with the reason. Same for Codex `args`.
- `ls`/`show`/`add` of a label that was skipped or came from a broken file now lists why under "not usable:" instead of only "configured: none found".
- `tests/test_config_files.py`: 15 tests, 13 fail on 0.2.2.

## 0.2.2 (2026-12-16)

Found by running the README quickstart against the live Hugging Face server: it imported a skill (`hf-mem`) that the server no longer serves, so step 2 failed for every new user. Hugging Face's catalogue went from 25 skills (2026-11-20) to 2 (2026-12-16); skillcourier read it correctly, the docs had gone stale.

- `add <server> <name>` for a name the server does not serve now says what it does serve: close matches (`did you mean 'hf-share-trace'?`), or all names when there are six or fewer, or a pointer to `ls`. Exit code is unchanged (2).
- README quickstart and sample output re-captured from the live server and no longer depend on a name that can vanish (`ls` first, then `add`).
- `SKILLCOURIER_LIVE=1 scripts/check.sh` imports the first two skills the live listing returns instead of hardcoded names, so the informational live job in CI cannot rot when a server changes its catalogue.
- `tests/test_cli.py`: 1 new test (fails on 0.2.1).

## 0.2.1 (2026-12-01)

Bad numeric and path arguments are now one-line errors (exit 2) before any work starts.

- `--timeout` and `auth login --wait` must be finite and above 0. A negative `--timeout` used to crash with a traceback in the reader thread, `inf` with an `OverflowError`, `nan` never timed out, and `--wait -5` / `--wait nan` printed "no browser callback within -5s".
- `auth login --port` and `dev-server --http` must be 0-65535. Out-of-range values used to crash in `bind()` with a traceback.
- `--diff-lines` cannot be negative (it silently dropped the last lines).
- `--header ':x'` (empty name) is refused instead of sent.
- `--cwd` must be an existing directory.
- `tests/test_arguments.py`: 18 tests, 14 of them fail on 0.2.0.

## 0.2.0 (2026-11-20)

OAuth 2.1 for HTTP servers that require a login. Most hosted skill servers do.

- `skillcourier auth login | status | logout`. Login uses authorization code + PKCE S256 over a 127.0.0.1 loopback redirect, with discovery via RFC 9728 protected resource metadata (from `WWW-Authenticate` or well-known) and RFC 8414 / OpenID metadata, dynamic client registration (RFC 7591) or `--client-id`, the `resource` indicator (RFC 8707) on both legs, and the `iss` check (RFC 9207).
- Refuses: resource metadata for another URL, an issuer mismatch, no S256, non-HTTPS endpoints outside loopback, state mismatch, wrong `iss`.
- Tokens live in one 0600 file keyed by canonical server URL and are sent only to that server. They refresh before expiry and on 401, keep rotated refresh tokens, and drop refused ones. `403 insufficient_scope` triggers a step-up login.
- Interactive commands log in on demand. `check --hook`, CI, pipes and `--no-login` never open a browser; they print the exact `auth login` command instead.
- `dev-server --http PORT --oauth`: a strict, auto-approving mock authorization server, for testing your own client or server setup.
- `check --hook` names the servers that need a login.
- A configured `Authorization` header still wins over OAuth.

## 0.1.0 (2026-11-20)

First release.

- MCP client over stdio and Streamable HTTP: protocol 2026-07-28 (`server/discover`, per-request `_meta`, metadata headers with base64 `Mcp-Name`), with the spec's legacy `initialize` fallback.
- SEP-2640 entry validation and verification: complete manifests, containment, case collisions, 512-file / 16 MiB limits, size + SHA-256 per file, frontmatter field-by-field.
- Import into `.claude/skills`, `~/.claude/skills`, `.agents/skills`, `~/.agents/skills` or any directory, with per-origin names, an origin-tagged description, provenance metadata, and `allowed-tools`/`hooks` stripped unless `--grant-tools`.
- `.skillcourier-lock.json` binds approval to (server label, uri) and the full resource set; `check` / `sync` revoke and re-prompt on any change, and restore missing or locally edited files.
- Server discovery from Claude Code (local, project, user scope) and Codex config, with `${VAR}` expansion that never writes secrets to disk.
- `dev-server`: a small spec-conformant server for a local skills folder.
- `check --hook` for a SessionStart warning when anything drifted.
