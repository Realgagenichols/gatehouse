# Claude Code hook protocol — verified facts (2026-11-19, code.claude.com/docs/en/hooks, /permissions, /settings)

1. PreToolUse `hookSpecificOutput.permissionDecision`: allow | deny | ask | defer (defer needs -p).
   `permissionDecisionReason` shown in the ask prompt / sent to Claude on deny. Combined across hooks:
   **deny > defer > ask > allow**. Hook "allow" does not bypass deny/ask rules.
   In -p Manual mode an "ask" is denied unless something approves it.
2. PostToolUse `hookSpecificOutput.updatedToolOutput` replaces what Claude sees, for built-in AND MCP
   tools — but the value MUST match the tool's output shape (Bash: stdout/stderr/interrupted/isImage);
   a mismatched value is silently ignored. `updatedMCPToolOutput` is the older MCP-only field.
   `additionalContext` is supported.
3. All matching hooks run in parallel; identical handlers across settings files run once.
4. Shell form runs via `sh -c` (quote paths). Exec form: `"args": [...]` spawns `command` directly
   without a shell — use it. Default timeout 600 s. Non-zero exit other than 2 = non-blocking error,
   the call PROCEEDS (fail-open) unless `onFailure: "block"` (v2.1.295+). Exit 2 blocks.
5. Matcher "*" / "" / omitted = all tools. MCP tools: `mcp__<server>__<tool>`.
6. Hooks merge across user / project / local / managed settings. CLAUDE_CONFIG_DIR relocates ~/.claude.

## Observed on a real install (live trial, 2026-11-20) — these override the docs above

7. **In `auto` permission mode a hook's "ask" is approved without showing the user anything.**
   The hook input carries `permission_mode` (`"auto"` observed). gatehouse therefore turns an ask
   into a deny in `auto`, `dontAsk` and `bypassPermissions` modes and names `gatehouse allow`.
8. **Hook changes in settings.json take effect in the running session** — no restart was needed
   (the first tool call after `gatehouse setup` was already checked).
9. A deny's reason is shown to the user as `PreToolUse:<Tool> hook error: <reason>`.
10. Commands the user types with `!` are not tool calls; PreToolUse hooks do not see them.
