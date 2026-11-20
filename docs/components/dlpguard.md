> **gatehouse note:** this began as the standalone README and is kept for its detail; commands are
> shown as gatehouse commands. For reference, the standalone names map as
> commands are: `gatehouse scan|verify` → `gatehouse scan|verify`; `gatehouse gateway run|validate|import|auth|emit-config`
> → `gatehouse gateway …`; `gatehouse audit|report|hook` → `gatehouse audit|report|hook`;
> `gatehouse setup|uninstall` → `gatehouse setup|uninstall`; `dlpguard` → `gatehouse classify`.
>
> In the suite, dlpguard is the **read guard** inside `gatehouse hook pre`: it no longer installs as a
> Claude Code plugin, no longer writes or trusts xattr tags (`--tag/--show-tags/--clear-tags` are gone),
> and a Restricted read now *asks* you instead of block-then-allow. Its policy lives at
> `~/.config/gatehouse/dlp-policy.toml`. Sections below that describe the plugin, xattrs or overrides are historical.

## The read guard today

**When it asks.** Only when a file is Restricted *because of something found in it*: data (an SSN, a
card number, a key), a data layout (a CSV column named `ssn`), or a secrets file name (`.env`). A file
that only *mentions* sensitive data — the words "SSN" or "password" in a README — keeps its Restricted
tier but does not ask. (A policy with `default_tier = "RESTRICTED"` still asks about files no rule
recognises; that setting is a deliberate "ask about anything unknown".)

**Allow list.** Files you trust — fixtures with fake SSNs, docs with sample credentials — go in
`~/.config/gatehouse/dlp-policy.toml`; they are not scanned and never ask:

```toml
[read_guard]
allow = ["~/code/shop/tests/**", "fixtures/", "*.md"]
```

| Pattern | Compared with | Example |
|---|---|---|
| starts with `/` or `~` | the file's whole path | `~/code/shop/tests/**` |
| anything else | the end of the path, on whole names | `*.md` = any file named `….md`; `tests/**` = anything under a folder named `tests`, anywhere |

`*` and `?` stay inside one file or folder name, `**` crosses folders (`tests/**/*.csv` also matches
`tests/x.csv`), `[a-z]` / `[!a-z]` is a character set, a trailing `/` means everything in the folder.
Matching is case-sensitive and uses the file's real path: `~/code/shop/**` works when `~/code` is a
symlink, but a symlink *inside* an allowed folder that points elsewhere is judged by where it points
and is not allowed. The first matching pattern wins and is written to the log.

**`gatehouse classify <file>…`** prints what the read guard makes of each file:

| Headline | Meaning |
|---|---|
| `RESTRICTED` | "The read guard asks you before an agent reads this file." (or "On your allow list (…) — the read guard does not ask.") |
| `MENTIONS ONLY` | "Mentions sensitive data but contains none — the read guard does not ask." |
| `NOTHING SENSITIVE` | "No sensitive data found." |

`--details` adds rule ids, the policy tier and how the file was read. `--check` prints one JSON line per
file (`tier`, `tier_value`, `restricted_by_values`, `findings_count`) and exits **1** when any file is
restricted because of data found in it — or when none of the paths could be read — and **0** otherwise;
mention-only files exit 0 and the allow list is not applied (`--check` reports what is in the file).
`[tiers.handling.<TIER>] warnings` in the policy are your own notes; there are none by default.

**For the suite layer.** `evaluate_read(path, *, budget_seconds=None) -> ReadVerdict`, never raises:

| Field | |
|---|---|
| `tier: str` | `restricted` / `confidential` / `internal` / `public` / `unknown` — unchanged by the rules above |
| `summary: str` | counts and kinds, never values; only what was *found* when `restricted_by_values` |
| `reasons: tuple[Reason, ...]` | every rule that fired (`rule`, `description`, `count`, `tier`) |
| `restricted_by_values: bool` | ask the user |
| `allowed: bool`, `allowed_by: str` | on the allow list (pattern as written); the file was **not** classified, so `tier` is `unknown` |

**Names.** Log: `~/.config/gatehouse/read-guard.log` (`$GATEHOUSE_DLP_LOG` moves it). Environment:
`GATEHOUSE_DLP_CONFIG`, `GATEHOUSE_DLP_LOG_LEVEL`, `GATEHOUSE_DLP_MAX_FILE_SIZE`,
`GATEHOUSE_DLP_SAMPLE_SIZE`, `GATEHOUSE_DLP_LOG_FILE` (classify only), `GATEHOUSE_DLP_BUDGET_SECONDS`;
the older `DLPGUARD_*` spellings of the first five are still read when the new name is unset.

---

*Everything below is the original standalone README.*

<div align="center">

# 🛡️ claude-dlp-guard

### Stop sensitive data from ever reaching the model.

A **rule-based data-loss-prevention hook for [Claude Code](https://claude.com/claude-code)** that classifies files _before_ Claude reads them — and blocks the ones full of SSNs, secrets, card numbers, and PII.

<br>

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg?style=flat-square)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Claude Code Plugin](https://img.shields.io/badge/Claude%20Code-Plugin-d97757.svg?style=flat-square)](https://claude.com/claude-code)
[![No AI/LLM](https://img.shields.io/badge/Classification-100%25%20Deterministic-0ea5e9.svg?style=flat-square)](#-why-rules-only)
[![Platform: macOS](https://img.shields.io/badge/Platform-macOS-000000.svg?style=flat-square&logo=apple&logoColor=white)](#requirements)

<br>

[**Install**](#-install) · [**How it works**](#-how-it-works) · [**Tiers**](#-the-four-tiers) · [**Config**](#-configuration) · [**Rule packs**](#-custom-rule-packs)

</div>

---

## The problem in one line

> Claude Code reads files on your behalf. If a file holds regulated data — SSNs, card numbers, ePHI, API keys, customer PII — that data lands in the model context and potentially in API logs. **Once it's sent, you can't un-send it.**

`claude-dlp-guard` is the deterministic guardrail that sits in front of every `Read`. It inspects the file locally, **with rules only — never AI**, and stops the read before anything sensitive leaves your machine.

<br>

## ✨ What you get

| | Feature |
|:-:|:--|
| 🚦 | **Pre-read interception** — a `PreToolUse` hook fires on every Claude Code `Read` |
| 🗂️ | **4-tier classification** — Restricted › Confidential › Internal › Public, highest tier wins |
| 🛑 | **Block-then-override** — restricted files are blocked on first read; tell Claude to proceed and the retry is allowed |
| ⚡ | **xattr caching** — classifications are cached as macOS extended attributes for near-instant repeat reads |
| 🧩 | **Pluggable rule packs** — PII, credentials, payment cards, file metadata, and structure built in |
| 🏥 | **Opt-in industry packs** — healthcare & financial, enabled with one config line |
| 🔍 | **Deep extraction** — reads inside PDF, DOCX, XLSX, CSV, JSON, and YAML, not just plain text |
| 🔐 | **Zero data leakage** — findings carry rule names and counts only, *never* the matched values |
| 🛟 | **Fails open** — any error allows the read; the guard never breaks your workflow |

<br>

## 🔬 How it works

```mermaid
flowchart LR
    A[Claude Code<br/>Read tool] -->|PreToolUse hook| B{dlpguard}
    B --> C[Metadata rules<br/>filename · path]
    C --> D[Text extraction<br/>txt · pdf · docx · xlsx]
    D --> E[Regex · Keyword<br/>Structure rules]
    E --> F{Highest tier?}
    F -->|RESTRICTED| G[🛑 Block + warn<br/>exit 2 / stderr]
    F -->|other| H[✅ Allow read]
    G -.->|user says proceed| H
```

Every file flows through the same pipeline — **metadata → extraction → rules → max-tier**. The highest triggered tier wins (no scoring, no averaging — simple and auditable). Credit-card matches are confirmed with the **Luhn algorithm**, and high-false-positive patterns require nearby context keywords before they fire.

<br>

## 🚦 The four tiers

<table>
<tr>
<th align="left">Tier</th>
<th align="left">Examples</th>
<th align="left">In practice</th>
</tr>
<tr>
<td>🔴 <b>Restricted</b></td>
<td>SSNs · card numbers · private keys · <code>.env</code> · ePHI</td>
<td><b>Blocked</b> on first read</td>
</tr>
<tr>
<td>🟠 <b>Confidential</b></td>
<td>Customer PII · internal financials · credentials in context</td>
<td>Default tier · allowed</td>
</tr>
<tr>
<td>🟡 <b>Internal</b></td>
<td>Non-public docs · internal tooling</td>
<td>Allowed</td>
</tr>
<tr>
<td>🟢 <b>Public</b></td>
<td>READMEs · open-source code · marketing copy</td>
<td>Allowed</td>
</tr>
</table>

> **Conservative by design:** when no rule matches, a file defaults to **Confidential** — because a false negative (leaking real data) is far worse than a false positive.

<br>

## 🛑 What a block looks like

When Claude reaches for a restricted file, you see exactly *why* it stopped — with counts and line numbers, never the data itself:

```text
RESTRICTED FILE BLOCKED: customer_export.csv

Detected:
  - Social Security Numbers (SSN)              (142 occurrences)
  - Phone numbers                              (138 occurrences)
  - Email addresses (in PII context)           (142 occurrences)
  - CSV columns with PII headers (ssn, dob…)   (3 occurrences)

Classified as Restricted per your organization's data classification policy.
```

Decide it's fine? Just tell Claude to proceed — the second read in the same session goes through.

<br>

## 📦 Install

`claude-dlp-guard` ships as a **Claude Code plugin** via a self-hosted marketplace. Two slash commands, run *inside* Claude Code:

```text
/plugin marketplace add Realgagenichols/claude-dlp-guard
/plugin install claude-dlp-guard@dlpguard
```

Restart Claude Code and the `Read` hook activates automatically. **No `git clone`, no shell scripts, no `settings.json` edits.**

### Requirements

- 🍎 **macOS** (the cache uses extended attributes)
- 🐍 **Python 3.9+**

<details>
<summary><b>⚙️ Unlock full functionality (optional deps)</b></summary>

<br>

The hook runs on **bare system Python** and gracefully degrades — it still classifies and still blocks. Install the optional extractors once to unlock content classification and caching:

```bash
pip3 install --user xattr pdfplumber python-docx openpyxl pyyaml chardet python-magic tomli
```

| Package | What it unlocks |
|---|---|
| `xattr` | Per-file classification cache (near-instant repeat reads) |
| `pdfplumber` · `python-docx` · `openpyxl` | Content classification for PDF · DOCX · XLSX |
| `pyyaml` | Structure detection in YAML |
| `chardet` | Encoding detection for non-UTF-8 text |
| `python-magic` | MIME-type detection (also: `brew install libmagic`) |
| `tomli` | Config parsing on Python 3.9–3.10 (stdlib `tomllib` on 3.11+) |

Without them, the hook skips PDF/DOCX/XLSX content extraction and re-classifies on every read — everything else works.

</details>

<details>
<summary><b>🔄 Migrating from a prior <code>install.sh</code> install</b></summary>

<br>

1. Open `~/.claude/settings.json` and remove any `PreToolUse` hook whose `command` references `~/.claude/claude-dlp-guard/` or `~/.claude/data-classification/`.
2. Delete the old install dirs:
   ```bash
   rm -rf ~/.claude/claude-dlp-guard ~/.claude/data-classification
   ```
3. *(Optional)* Clear stale tags: `xattr -d org.dlpguard.tier <file>` (or `com.lumindigital.classification` for the original namespace).
4. Run the marketplace install commands above.

</details>

<br>

## 🖥️ CLI (developer / power-user)

The `dlpguard` CLI is **not** installed by the plugin — it's a separate developer tool. Clone and install editable:

```bash
git clone https://github.com/Realgagenichols/claude-dlp-guard.git
cd claude-dlp-guard
uv sync                                    # or: pip install -e ".[full]"
```

```bash
uv run dlpguard <file>                     # 📊 Full classification report
uv run dlpguard --check <file>             # 🤖 Machine-readable JSON, exit 1 if RESTRICTED
uv run dlpguard --tag <file>               # 🏷️  Classify and write xattr tag
uv run dlpguard --show-tags <file>         # 👁️  Show existing xattr tags
uv run dlpguard --clear-tags <file>        # 🧹 Remove xattr tags
uv run dlpguard --no-cache <file>          # ♻️  Force re-classification
uv run dlpguard --no-color <file>          # 🎨 Disable ANSI colors
```

> `gatehouse classify ...` works equivalently.

<br>

## ⚙️ Configuration

Everything works out of the box. To customize, copy the annotated example and edit:

```bash
cp examples/policy.toml.example ~/.config/dlpguard/policy.toml
```

Override **tier labels**, **per-tier handling messages**, the **default tier**, and **which rule packs are enabled**. Enabling the healthcare pack, for example, is one line:

```toml
[rules]
enabled = ["pii", "credentials", "payment_cards", "files", "structure", "healthcare"]
```

> Point `DLPGUARD_CONFIG=<path>` at a custom location, or tune runtime knobs with `DLPGUARD_MAX_FILE_SIZE`, `DLPGUARD_SAMPLE_SIZE`, and `DLPGUARD_LOG_LEVEL`.

<br>

## 🧩 Custom rule packs

Drop a Python file exporting a `RULES = [...]` list into a directory, then point your policy at it:

```toml
[rules.extra_dirs]
paths = ["~/my-org/dlp-rules/"]
```

See [CONTRIBUTING.md](CONTRIBUTING.md#adding-a-rule-pack) for the rule format and supported rule types (`regex`, `keyword`, `metadata`, `structure`).

<br>

## 🔒 Why rules only

This tool is **intentionally rule-based** — regex, keywords, metadata, and structure detection. It will **never** use AI/LLM to analyze file contents.

> A DLP tool whose entire job is to keep sensitive data out of AI tools cannot itself send that data to an AI to make its decision. Determinism *is* the security property.

<br>

## 🛠️ Development

```bash
uv sync
uv run pytest -v          # full scenario suite (each test maps to a SPEC.md scenario)
uv run ruff check .       # lint
```

The single source of truth is [SPEC.md](SPEC.md) — RFC 2119 requirements (`R1`, `R2`, …) with Given/When/Then scenarios that map directly to tests.

<br>

## 🗑️ Uninstall

Inside Claude Code:

```text
/plugin uninstall claude-dlp-guard@dlpguard
/plugin marketplace remove dlpguard
```

<br>

---

<div align="center">

**MIT Licensed** · see [LICENSE](LICENSE) — Contributions welcome, see [CONTRIBUTING.md](CONTRIBUTING.md) & [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

<sub>Built to keep your data where it belongs — on your machine.</sub>

</div>
