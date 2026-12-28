# Curator Runtime Live Quota Usage (`curator-runtime usage`, `SPEC-006`)

`curator-runtime usage` provides read-only, non-interactive, bounded live provider quota inspection across built-in quota-capable harnesses (`codex_cli`, `claude_code`, `antigravity`, `muse`) and registered external `curator-vendor-plugin/v1` plugins.

## CLI Surface

```bash
curator-runtime usage [--vendor <id>] [--harness <id>] [--timeout <dur>] [--curator-home <dir>] [--json]
```

- `--vendor <id>`: Filter to one built-in vendor (`openai`, `anthropic`, `google`, `alibaba`, `moonshot`) or registered external vendor plugin.
- `--harness <id>`: Filter to one built-in harness (canonical ID or alias such as `codex_cli`, `claude_code`, `antigravity`, `muse`, `kimi_code`, `pi`) or registered external harness plugin.
- `--timeout <dur>`: Shared command-wide & per-provider deadline (`500ms`..`60s`, default `15s`).
- `--curator-home <dir>`: Optional Curator home directory for B10 two-layer plugin registry resolution.
- `--json`: Emit a closed `curator-runtime-usage/v1` JSON object conforming to `schemas/usage/v1/curator-runtime-usage-v1.schema.json`. When omitted, prints a terminal-safe display-cell-aligned plain-text table.

### Exit Codes

- `0`: Valid report emitted (including partial reports with `partial: true` where individual providers report `unavailable`, `unauthenticated`, `unsupported`, or `error`).
- `1`: Fatal pre-probe error (untrusted/corrupt B10 config, protected-root collision, unknown `--vendor`/`--harness`, statically incompatible `(--vendor, --harness)` pair, or stdout write error).
- `2`: Invalid flags, positional arguments, explicit empty filter values, control characters in flag values, or `--timeout` outside `[500ms, 60s]`.

## External Vendor Plugin `usage` Opt-In

External vendor plugins implementing `curator-vendor-plugin/v1` (`SPEC-004`) opt in by advertising `"supports_usage": true` in `manifest`:

- Plugins with `"supports_usage": false` (default) are never invoked on `usage` and report `status: "unsupported"`, `error_code: "usage_unsupported"`.
- Authorized credential env vars (`allowed_auth_env ∩ manifest.auth_env_vars`) are forwarded to `usage` ONLY when the operator explicitly sets `allow_usage_env: true` (default `false`) in `config.json`.
- Both `manifest` and `usage` run under an explicit minimal non-ambient environment with `BROWSER=/usr/bin/false`, `NO_BROWSER=1`, unconditional `-pgid` `SIGKILL` cleanup, and triple-layer privacy auditing.

## Security & Custody Guarantees

- Never opens, stats contents of, or lists files inside any harness home (`~/.codex`, `~/.claude`, `~/.gemini`, `~/.config/muse`, etc.); enforces one immutable lexical + physical-target `ProtectedRoots` inventory before B10 config loading or any subprocess launch.
- Separates binary-resolution env from child execution env, filters inherited `PATH` segments colliding with protected roots strictly prior to bare-name `PATH` lookup (while preserving fail-closed `protected_root` enforcement on all-protected `PATH`, explicit binary overrides, symlink targets, and `ForbiddenRoots`), forwards only authority-only credential-free proxy URLs and valid host/IP/CIDR `NO_PROXY` entries, excludes indirect credential pointers, pins `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` on `agy --version`/`--help` preflights while forwarding caller's `AGY_CLI_FORCE_FILE_TOKEN_STORAGE` verbatim on `--print=/usage` (preserving native macOS Keychain auth when unset and file-only custody when set to `true`), pins `AGY_CLI_DISABLE_AUTO_UPDATE=true` + `BROWSER=/usr/bin/false` + `NO_BROWSER=1`, validates `agy` (`1.5.16 <= version < 2.0.0` + exact option-boundary `RequiredQuotaFlags()` across bounded stdout/stderr `--help` accepting both `--flag=` and bare `--flag`), and binds executable `(dev, ino)` continuity across preflight and quota execution.
- Audits every emitted JSON field and post-transform table cell against exact forwarded secret variants (raw/URL/base64), known token families, paths, emails, IPs, C0/C1/CSI/bidi/combining characters, and bounds output strictly to `<= 512 KiB`.
- **Two-Pipe Handshake TCB Boundary:** During JSON-RPC handshakes (`codex`), the supervisor drains and rejects all readable premature stdout bytes under `rpcWaitInit` up through a final non-blocking `poll(outR)` immediately preceding `write(stdinW)` for `AfterInitialize`. Because POSIX provides no kernel-atomic `poll(fdA) + write(fdB)` primitive across two independent pipes to an asynchronous peer process, an unrequested frame written by a hostile child strictly between that final poll and `write(stdinW)` syscall entry is an irreducible OS-level boundary; containment of malicious same-UID executables remains the OS sandbox boundary (`curator-seat`/`curator-firewall`).
