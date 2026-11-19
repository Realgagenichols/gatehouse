"""Which agents are on this machine, and every MCP server they can start (SPEC R38).

One module answers both questions for `setup`, `status` and `scan --all`, so the three can
never disagree about what is installed. Client detection is the firewall's (it decides what
`setup` wires); server parsing is the vetter's (it validates each entry strictly). This module
joins them and adds the one thing neither knew: after `setup`, a client's servers live behind
the gatehouse gateway, in its YAML config — they are still that client's servers.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from gatehouse.frisk.core.clientconfig import ConfigError, parse_client_config
from gatehouse.selfprotect import config_dir
from gatehouse.tollbooth.onboard import Client, detect_clients

GATEWAY_KEY = "gatehouse"

__all__ = ["Client", "DiscoveredServer", "Discovery", "config_dir", "detect_clients",
           "discover_servers"]


@dataclass(frozen=True)
class DiscoveredServer:
    client: str          # claude-code | claude-desktop | cursor
    name: str            # the server's key in its client config
    source: Path         # the file that declares it
    entry: dict          # client-config shaped: {command,args,env} | {url} (+ disabled)
    routed: bool = False  # True when it already runs behind the gatehouse gateway

    @property
    def key(self) -> str:
        """Unique across clients: two clients may both name a server `github`."""
        return f"{self.client}/{self.name}"

    @property
    def disabled(self) -> bool:
        return self.entry.get("disabled") is True or self.entry.get("enabled") is False


@dataclass
class Discovery:
    clients: list[Client]
    servers: list[DiscoveredServer] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)  # unreadable files, never their contents


def _valid_entries(servers: object, source: Path) -> tuple[dict, list[str]]:
    """Each entry validated ON ITS OWN by the vetter's strict parser: one malformed server is
    reported and skipped, never allowed to fail the whole file (cold review M-7)."""
    if not isinstance(servers, dict):
        return {}, []
    good, problems = {}, []
    for name, entry in servers.items():
        try:
            parse_client_config(json.dumps({"mcpServers": {name: entry}}))
        except (ConfigError, TypeError, ValueError) as exc:
            problems.append(f"{source}: server {name!r} skipped — not a valid MCP entry "
                            f"({type(exc).__name__})")
            continue
        good[name] = entry
    return good, problems


def _load_json(path: Path) -> tuple[dict | None, str | None]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        return None, f"{path}: unreadable ({type(exc).__name__})"
    except ValueError:
        return None, f"{path}: not valid JSON"
    return (data if isinstance(data, dict) else None), None


def _json_servers(path: Path) -> tuple[dict, list[str]]:
    """The `mcpServers` (or VS Code `servers`) of a client config, entry by entry."""
    data, problem = _load_json(path)
    if data is None:
        return {}, [problem] if problem else []
    return _valid_entries(data.get("mcpServers") or data.get("servers") or {}, path)


def _claude_json(home: Path, env: Mapping[str, str]) -> Path:
    """Claude Code's state file: `$CLAUDE_CONFIG_DIR/.claude.json` when the config dir is moved,
    else `~/.claude.json` (cold review M-6)."""
    override = env.get("CLAUDE_CONFIG_DIR") or ""
    if override.startswith("~/"):
        return home / override[2:] / ".claude.json"
    return Path(override) / ".claude.json" if os.path.isabs(override) else home / ".claude.json"


def _claude_code_sources(home: Path, env: Mapping[str, str],
                         cwd: Path) -> tuple[list[tuple[Path, dict]], list[str]]:
    """Claude Code's three scopes in ITS precedence order — local, then project, then user —
    so a name defined twice resolves to the server Claude Code actually runs. Project servers
    (`.mcp.json`, which arrives with any cloned repo) count only once the user has approved
    them in Claude Code; an unapproved one is reported and never started."""
    sources: list[tuple[Path, dict]] = []
    problems: list[str] = []
    state_path = _claude_json(home, env)
    state, problem = _load_json(state_path) if state_path.is_file() else (None, None)
    if problem:
        problems.append(problem)
    state = state or {}
    projects = state.get("projects") if isinstance(state.get("projects"), dict) else {}
    local = projects.get(str(cwd)) if isinstance(projects.get(str(cwd)), dict) else {}

    entries, bad = _valid_entries(local.get("mcpServers") or {}, state_path)
    sources.append((state_path, entries))
    problems += bad

    project_file = cwd / ".mcp.json"
    if project_file.is_file():
        entries, bad = _json_servers(project_file)
        problems += bad
        enabled = set(local.get("enabledMcpjsonServers") or [])
        disabled = set(local.get("disabledMcpjsonServers") or [])
        approve_all = local.get("enableAllProjectMcpServers") is True
        approved = {}
        for name, entry in entries.items():
            if name not in disabled and (approve_all or name in enabled):
                approved[name] = entry
            elif name not in disabled:
                problems.append(f"{project_file}: server {name!r} not approved in Claude Code "
                                "— not vetted (approve it in Claude Code, then re-run)")
        sources.append((project_file, approved))

    entries, bad = _valid_entries(state.get("mcpServers") or {}, state_path)
    sources.append((state_path, entries))
    problems += bad
    return sources, problems


def _routed_servers(client: str, gdir: Path) -> tuple[Path, dict] | None:
    """Servers `setup` moved behind the gateway: they live in the client's firewall YAML."""
    path = gdir / f"{client}.yaml"
    if not path.is_file():
        return None
    from gatehouse.tollbooth.config import ConfigError as GatewayConfigError
    from gatehouse.tollbooth.config import HttpUpstreamConfig, load_config

    try:
        config = load_config(path)
    except (GatewayConfigError, OSError, ValueError):
        return None
    entries: dict[str, dict] = {}
    for name, upstream in config.servers.items():
        if isinstance(upstream, HttpUpstreamConfig):
            entries[name] = {"url": upstream.url}
        else:
            entries[name] = {"command": upstream.command, "args": list(upstream.args),
                             "env": dict(upstream.env)}
    return path, entries


def discover_servers(home: Path | None = None, env: Mapping[str, str] | None = None,
                     cwd: Path | None = None, platform: str = sys.platform) -> Discovery:
    home = Path.home() if home is None else home
    env = os.environ if env is None else env
    cwd = Path.cwd() if cwd is None else cwd
    found = Discovery(clients=detect_clients(home, env, platform))
    gdir = config_dir(home, env)
    for client in found.clients:
        sources: list[tuple[Path, dict, bool]] = []
        if client.kind == "hooks":
            scoped, problems = _claude_code_sources(home, env, cwd)
            sources += [(p, srv, False) for p, srv in scoped]
            found.problems += problems
        elif client.path.is_file():
            servers, problems = _json_servers(client.path)
            found.problems += problems
            sources.append((client.path, servers, False))
        routed = _routed_servers(client.name, gdir) if client.kind == "gateway" else None
        if routed is not None:
            sources.append((routed[0], routed[1], True))
        seen: set[str] = set()
        for source, servers, is_routed in sources:
            for name, entry in servers.items():
                if name == GATEWAY_KEY or not isinstance(entry, dict) or name in seen:
                    continue
                seen.add(name)
                found.servers.append(DiscoveredServer(client.name, name, source, dict(entry),
                                                      is_routed))
    return found


def as_client_config(servers: list[DiscoveredServer]) -> dict:
    """One client-config document holding every discovered server under its unique key —
    the input `gatehouse scan --all` hands the vetter."""
    return {"mcpServers": {s.key: s.entry for s in servers}}
