# gatehouse

One install that puts a security perimeter around your AI agent.

| | Component | What it does |
|---|---|---|
| 🔎 | **vet** (`gatehouse scan`, `verify`) | Connects to an MCP server in a sandbox with decoy credentials, runs deterministic detectors on the tool definitions the model would see, and locks them so a later rug-pull is caught. |
| 🧱 | **firewall** (`gatehouse gateway`, `audit`, `report`) | Policy + DLP on every tool call and result, as a Claude Code hook or an MCP gateway, with a hash-chained audit log. |
| 🛡️ | **read guard** (`gatehouse classify`) | Classifies a file before the agent reads it; Restricted data (SSNs, card numbers, keys) needs your OK. |

> Status: M1 (consolidation) — the components work through one CLI. One-command `gatehouse setup`
> lands in M3; see `SPEC.md` → Milestones.

## Install (from source)

```sh
uv tool install --from . agent-gatehouse
gatehouse --help
```

## Component docs

The original component READMEs are kept in `docs/components/` (frisk, tollbooth, dlpguard).
Command names there map to gatehouse as: `frisk scan|verify` → `gatehouse scan|verify`;
`tollbooth run|validate|import|auth|emit-config` → `gatehouse gateway …`;
`tollbooth audit|report|hook` → `gatehouse audit|report|hook`; `dlpguard` → `gatehouse classify`.

## Benchmark (maintainers)

`bench/poison-garden/` is a corpus of deliberately malicious MCP servers for measuring scanners.
It is a separate distribution, never installed with gatehouse and never imported by it. See its
README before running anything there.

## Development

```sh
uv sync --all-packages
uv run pytest                     # suite: frisk + tollbooth + dlpguard + suite tests
uv run ruff check .
(cd bench/poison-garden && uv run --package poison-garden pytest)
```

MIT licensed.
