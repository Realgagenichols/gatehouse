# Security policy

gatehouse is a security tool, so a flaw in it can leave people exposed while they believe they
are protected. Please report vulnerabilities privately; we take every report seriously.

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private reporting instead: on this repository's
**Security** tab, choose **Report a vulnerability**. Include:

- the gatehouse version (`gatehouse --version`), your OS, and the agent client involved
  (Claude Code, Claude Desktop or Cursor) with its version;
- what you expected gatehouse to stop or record, and what it did instead;
- the smallest reproduction you can manage: a tool call, a file, an MCP server definition or a
  policy. **Use fake secrets and fake personal data.** Never send real ones.

You can expect an acknowledgement within 5 days and an assessment within 14. Fixes for confirmed
issues ship as a new release with an advisory crediting you, unless you would rather stay
anonymous. Please give us 90 days, or until a fix is released if that comes first, before
disclosing publicly.

## Supported versions

Only the latest release gets security fixes. gatehouse is in beta (0.x), so upgrade to the
newest release before reporting:

```sh
uv tool upgrade agent-gatehouse
```

## What counts as a vulnerability

Any way an agent, a malicious MCP server or a file it reads can do one of the following:

- get a tool call past an `enforce`-mode policy that should deny it;
- read a file the read guard should have asked about or blocked;
- get a secret or a personal record through DLP that a built-in pattern is meant to catch;
- change gatehouse's own configuration, policy, hooks or audit log through the agent;
- alter or delete audit events without `gatehouse audit verify` noticing;
- escape the vet sandbox on macOS, or make vetting run a server's code before you consent;
- get gatehouse to log a secret or a customer's data.

## Known limits (not vulnerabilities)

These are documented trade-offs, listed in the README under **Limits — read these**. A report
that shows one of them is much worse than described is still welcome.

- A vet "pass" means no known pattern matched. Paraphrased or novel instructions can get past
  pattern matching.
- On Linux the vet sandbox has no filesystem or network confinement, and it warns you so.
- Shell commands are only checked for gatehouse's paths and commands spelled out in full.
  Changing directory first, globs, wrappers like `env` or `sudo`, commands aimed at a parent
  directory (`rm -rf ~/.config`), pipes into `xargs`, and paths built at run time get past it
  (README, **Limits**). A report of a literal spelling that is NOT caught is a vulnerability.
- If the installed `gatehouse` program is removed by one of the routes above, Claude Code runs
  tool calls without the hook.
- `observe` mode records and warns but does not block, by design.
- Commands you run yourself (for example with `!` in Claude Code) do not pass through agent
  hooks.
- The read guard pre-checks single-file `Read` and `Grep` only. For everything else, the
  firewall's redaction of results is the backstop.
