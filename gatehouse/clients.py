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


def _json_servers(path: Path) -> tuple[dict, str | None]:
    """The `mcpServers` object of a client config, validated per entry by the vetter's parser."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return {}, f"{path}: unreadable ({type(exc).__name__})"
    try:
        parse_client_config(text)  # strict shape check; raises on a malformed entry
        data = json.loads(text)
    except (ConfigError, ValueError) as exc:
        return {}, f"{path}: not a valid MCP config ({type(exc).__name__})"
    servers = data.get("mcpServers") or data.get("servers") or {}
    return (servers if isinstance(servers, dict) else {}), None


def _claude_code_sources(home: Path, cwd: Path) -> list[tuple[Path, dict]]:
    """Claude Code keeps user-scope servers in ~/.claude.json, local-scope ones under that
    file's `projects[<cwd>]`, and project-scope ones in <cwd>/.mcp.json."""
    out: list[tuple[Path, dict]] = []
    user = home / ".claude.json"
    if user.is_file():
        try:
            data = json.loads(user.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if isinstance(data, dict):
            if isinstance(data.get("mcpServers"), dict):
                out.append((user, data["mcpServers"]))
            local = (data.get("projects") or {}).get(str(cwd)) if isinstance(
                data.get("projects"), dict) else None
            if isinstance(local, dict) and isinstance(local.get("mcpServers"), dict):
                out.append((user, local["mcpServers"]))
    project = cwd / ".mcp.json"
    if project.is_file():
        servers, _ = _json_servers(project)
        if servers:
            out.append((project, servers))
    return out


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
            sources += [(p, s, False) for p, s in _claude_code_sources(home, cwd)]
        elif client.path.is_file():
            servers, problem = _json_servers(client.path)
            if problem:
                found.problems.append(problem)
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
