# gatehouse

**One install that puts a security perimeter around your AI agent.**

```sh
uv tool install agent-gatehouse      # or: pipx install agent-gatehouse
gatehouse setup                      # shows a plan, asks, then protects every agent it finds
gatehouse status                     # am I protected?
```

`setup` finds Claude Code, Claude Desktop and Cursor and shows you exactly which files it will
change and which MCP servers it will start to vet them. Only after you agree does it vet the
servers, back up your configs and wire everything in **observe mode** — nothing is blocked until
you say so. `--dry-run` shows the plan and starts nothing. `gatehouse uninstall` puts it all back.

## What you get

| | | |
|---|---|---|
| 🔎 **Vet** | before a server runs | Every MCP server is started in a sandbox with decoy credentials, and the tool definitions the model would read are checked for prompt injection, hidden text, credential-fishing parameters and impersonated tool names. What it saw is locked, so a server that changes after you approved it — a *rug-pull* — shows up in `gatehouse verify --all`. |
| 🧱 **Firewall** | on every tool call | Policy and data-loss prevention on every call and result: block `curl … \| sh`, stop an AWS key from leaving in a GitHub issue, redact credentials out of tool output before the model sees them. Claude Code is covered through its hooks (built-in and MCP tools); Claude Desktop and Cursor through an MCP gateway. |
| 🛡️ **Read guard** | before a file is read | When Claude Code is about to read a file full of Social Security numbers, card numbers, private keys or patient data, you are asked first — with a summary of *what kinds* of data it holds, never the values. |
| 📜 **Audit** | always | A hash-chained log of every decision, which `gatehouse audit verify` can prove was not edited. Secret values never appear in it. |
| 🔒 **Self-protection** | always | The agent cannot edit gatehouse's config, its hooks or its audit log, and cannot run `gatehouse setup`, `uninstall` or `mode` itself — in observe mode too. |

Everything is deterministic and local: no AI judges another AI, nothing is sent anywhere.

## Day to day

```sh
gatehouse status                 # wiring, mode, last vet results, audit health — one screen
gatehouse report                 # what the firewall saw, and what it would have stopped
gatehouse mode enforce           # start blocking (and `gatehouse mode observe` to go back)
gatehouse scan --all             # vet every server, e.g. after installing a new one
gatehouse verify --all           # has any server changed since it was vetted?
gatehouse scan --all --accept-changes   # after reviewing a change: make it the new baseline
gatehouse uninstall              # remove everything setup added, restore your configs
```

A sensible rollout: run a few days in observe mode, read `gatehouse report`, then
`gatehouse mode enforce`.

A server that changed since it was vetted is reported as **CHANGED** by both `scan --all` and
`verify --all`, and its old baseline is kept until you accept the change — re-scanning never
quietly forgets a rug-pull. Servers from a repository's `.mcp.json` are vetted only once you
have approved them in Claude Code, so running gatehouse inside a cloned repo starts nothing new.

### When gatehouse asks or blocks

- **"gatehouse read guard: customers.csv looks like restricted data (9× Social Security
  Numbers …). Allow the agent to read it?"** — answer in Claude Code's prompt. Yes lets that
  one read through.
- **"gatehouse: claude/Bash denied by policy rule 'no-pipe-to-shell'"** — a firewall rule (enforce
  mode). Rules live in `~/.config/gatehouse/claude-code.yaml`; edit it yourself, then
  `gatehouse gateway validate -c <file>`.
- **"… is not allowed from the agent"** — self-protection. Do it yourself in a terminal.

## Other commands

| Command | |
|---|---|
| `gatehouse scan <command or URL>` | vet one server before you install it (`--format json\|sarif` for CI) |
| `gatehouse classify <file…>` | what the read guard thinks of a file |
| `gatehouse audit verify\|query\|replay` | inspect the audit log |
| `gatehouse gateway run\|validate\|import\|auth\|emit-config` | run or hand-configure the MCP gateway |

`gatehouse <command> --help` has every option. Deeper documentation for each component —
detectors, policy language, DLP patterns, rule packs — is in [`docs/components/`](docs/components/).

## Where things live

`~/.config/gatehouse/` holds the firewall config per client (`claude-code.yaml`,
`claude-desktop.yaml`, `cursor.yaml`), the read-guard policy (`dlp-policy.toml`, optional — see
[`examples/dlp-policy.toml.example`](examples/dlp-policy.toml.example)), the audit log, vet
results and locks (`vet/`), and backups of every file setup changed (`backups/`). The firewall
configs hold your MCP servers' own environment (tokens included) once setup routes them, so the
directory is private (0700) and the agent is not allowed to read it without asking.

## Limits — read these

- **Vet "pass" means no known pattern matched**, not that a server is safe. A paraphrased
  instruction gets past pattern matching; the firewall and audit log are the next line.
- **The vet sandbox is strong on macOS only** (`sandbox-exec`). On Linux a server under scan
  gets a scrubbed environment, a fake home and time limits, but no filesystem or network
  confinement — and a warning saying so.
- **Self-protection is exact for file tools, best-effort for shell commands.** A command that
  builds the path to gatehouse's config at run time gets past it. The audit log still records
  the call. It also does not guard the installed `gatehouse` program itself (its virtualenv);
  install it with `uv tool install`, outside any project the agent works in.
- **The read guard checks `Read` and `Grep` of a single file before they run.** A `Grep` over a
  whole directory, or `cat` in a shell, is not pre-checked — there the firewall's redaction of
  the result (SSNs, card numbers, keys) is the backstop. UTF-16 files and text past the first
  million characters are not classified.
- **A damaged audit log is never reported as intact**, but when the chain is recovered after
  corrupted lines, `audit verify` cannot tell how many events those lines replaced. Deleting
  events from the end of a log is only detectable against a head you recorded elsewhere.
- **In non-interactive `claude -p` runs an `ask` becomes a deny** (Claude Code's rule), so a
  read of a restricted file fails instead of prompting.
- **Cursor** runs through the gateway; its support is not yet verified against Cursor itself.

## For maintainers: the benchmark

`bench/poison-garden/` is a corpus of deliberately malicious MCP servers for measuring MCP
scanners — including gatehouse's own vetter. It is a separate package that is never installed
with gatehouse and never imported by it: its value depends on independence from the scanner it
measures. Read its README (especially *Safety*) before running anything there.

## Development

```sh
uv sync --all-packages
uv run pytest                                   # suite
uv run ruff check .
(cd bench/poison-garden && uv run --package poison-garden pytest)
```

On macOS, keep the virtualenv outside an iCloud-synced folder (see `tasks/lessons.md` L1).

gatehouse merges four earlier projects — frisk, tollbooth, claude-dlp-guard and poison-garden —
into one install. MIT licensed.
