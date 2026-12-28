# Curator External Plugin Protocols v1 (`SPEC-004` & `SPEC-005`)

Curator Runtime separates the **protocol boundary** from the **repository boundary**:

- **`curator-vendor-plugin/v1`** (`SPEC-004`, schema `schemas/plugins/v1/curator-vendor-plugin-v1.schema.json`): plug custom-proxied or private-endpoint LLM vendors into built-in harnesses (`codex_cli`, `claude_code`) or external harness plugins.
- **`curator-harness-plugin/v1`** (`SPEC-005`, schema `schemas/plugins/v1/curator-harness-plugin-v1.schema.json`): plug external CLI agent harnesses into built-in vendors (`openai`, `anthropic`, `google`, `moonshot`, `alibaba`) or external vendor plugins, with optional declarative `acp/v1` `structured_adapter` advertisement.

## Security Boundary (Fail-Closed)

1. **Zero ambient `PATH` discovery:** Every plugin MUST be explicitly registered under `plugins.vendors.<id>` or `plugins.harnesses.<id>` in `~/.curator/config.json` (or locked in root-owned `/etc/curator/config.json`) with an absolute non-symlink `binary` path and pinned 64-char lowercase hex `sha256`.
2. **TOCTOU-hardened custody:** Ancestor `openat(O_NOFOLLOW)` + `fstat` walk, regular file with `nlink == 1`, non-group/world-writable binary and immediate parent, stream-copy + SHA-256 verification into a private `0700` `<curator_home>/.plugin-exec/` staging file before `execve`, plus mandatory dead-PID stale file cleanup.
3. **Zero self-authorizing secrets:** Manifests never authorize host env vars. Operators explicitly grant `allowed_auth_env` on vendor registrations and `allowed_credential_targets` on harness registrations. `probe`, `resolve_overlay`, and `plan_launch` receive presence booleans or credential names ONLY — never raw secret values.
4. **Owning harness policy governs Quadrant 2:** External vendor overlays carry typed `EndpointSpec` + non-secret `env` + `credential_env_refs` (never raw `extra_args` into built-in harnesses) and compose directly through `pkg/agentic/systems/{codex,claude}` `BuildPlan`.

## Operational Contracts & Limits

- **Six-field `RuntimeSnapshot` (`seat-runtime/v1`) & `launch-spec/v1` parity:** External plugins require zero structural changes to `launch-spec/v1` (17 fields) or `seat-runtime/v1` (`version`, `seat`, `last_conversation_id`, `profile_rev`, `started_at`, `exit_status`). Hosted `curator run --seat` deduplicates any leading host-forwarded prefix matching saved `extra_args` so saved args are never passed twice across direct, hosted, fresh, or resumed launches.
- **Hosted `up` credential availability:** Because `probe`, `resolve_overlay`, and `plan_launch` receive presence booleans or env names only (zero secret values), operators launching hosted seats with external plugins supply required credential env vars in the seat launch environment or allowlist them explicitly in `environments.passable_env_names`; `curator run` binds them into the final child process only at live `exec` time (never in `--dry-run`, JSON, or logs).
- **Cancellation & residual `SIGKILL` cleanup:** `curator` sends `SIGTERM` with a `2.5s` grace window before `SIGKILL`, exceeding `curator-runtime`'s `2.0s` child process-group reap window so plugin subprocesses and staged `.plugin-exec/` binaries clean up cleanly on normal cancellation. An uncatchable `SIGKILL` of `curator-runtime` itself can leave at most one `0700` staged copy under `<curator_home>/.plugin-exec/exec-<pid>-*.bin`, which is reaped on subsequent runs once the owning PID is confirmed dead (`ESRCH`) and older than `60s`.

## Public Go SDK & Bridges

- `pkg/pluginsdk`: wire types, strict duplicate-key/case-exact JSON codec, shared validator, `ServeVendor` / `ServeHarness`, and `SelfTestVendor` / `SelfTestHarness`.
- `pkg/bridges/openai_compat`, `pkg/bridges/codex`, `pkg/bridges/claude`: typed `ResolveOverlayResult` builders.
- `pkg/bridges/acp`: declarative `acp/v1` `StructuredAdapter` builder & validator.
- Standalone out-of-tree examples: `examples/plugins/acme-proxy-vendor/` and `examples/plugins/example-cli-harness/`.
