"""Gateway configuration: load + validate tollbooth.yaml, emit client config."""

import hashlib
import json
import os
import re
import shutil
import sys
from collections.abc import Mapping
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from gatehouse.tollbooth.dlp import PATTERN_IDS
from gatehouse.tollbooth.paths import display_path, shell_path  # noqa: F401 — re-exported
from gatehouse.tollbooth.policy import Decision, Rule


class ConfigError(Exception):
    """Raised for any configuration problem; message is user-facing."""


# The hook adapter (R15) routes the client's native tools under this virtual
# server name. Rules may target it without declaring an upstream — it never
# launches a process.
VIRTUAL_SERVER = "claude"


def _os_error_detail(exc: OSError) -> str:
    """Why a file could not be read, without the errno or a repeated path."""
    if isinstance(exc, PermissionError):
        return "permission denied"
    if isinstance(exc, IsADirectoryError):
        return "it is a folder, not a file"
    return (exc.strerror or "it could not be opened").lower()


def _yaml_error_detail(exc: yaml.YAMLError) -> str:
    """Describe a YAML error without its source snippet (which may hold secrets)."""
    if not isinstance(exc, yaml.MarkedYAMLError):
        return "syntax error"
    parts = [text for text in (exc.context, exc.problem) if text]
    mark = exc.problem_mark
    if mark is not None:
        # Coordinates only — str(mark) would pull in the source snippet.
        parts.append(f"(line {mark.line + 1}, column {mark.column + 1})")
    return " ".join(parts) or "syntax error"


class StdioUpstreamConfig(BaseModel):
    """Launch spec for one upstream stdio MCP server (subprocess)."""

    model_config = ConfigDict(extra="forbid")

    command: str
    args: list[str] = []
    env: dict[str, str] = {}


# `${VAR}` references inside header values, resolved from the environment at
# upstream startup (not config load — see HttpUpstream). Shape-checked here.
_ENV_REF = re.compile(r"\$\{([A-Za-z_]\w*)\}")


def expand_env_refs(value: str, env: Mapping[str, str]) -> str:
    """Replace every `${VAR}` in `value` using `env`.

    Raises KeyError(var_name) if a referenced variable is unset, so the caller
    can fail closed naming the variable — never the (secret) resolved value.
    """

    def _replace(match: re.Match[str]) -> str:
        var = match.group(1)
        if var not in env:
            raise KeyError(var)
        return env[var]

    return _ENV_REF.sub(_replace, value)


# The default loopback port for the OAuth redirect (N2). Registered as the exact
# redirect_uri during dynamic client registration; overridable per server.
DEFAULT_OAUTH_CALLBACK_PORT = 8765


class OAuthConfig(BaseModel):
    """OAuth 2.0 authentication for an HTTP upstream (N2).

    Declaring this block opts the server into the SDK's `OAuthClientProvider`
    flow (auth-code + PKCE, on-disk token store). Only the shape is validated
    here; token presence is runtime state checked at upstream startup, so
    `tollbooth validate` stays disk- and environment-independent.
    """

    model_config = ConfigDict(extra="forbid")

    type: Literal["oauth"]
    scopes: list[str] = []
    callback_port: int = Field(default=DEFAULT_OAUTH_CALLBACK_PORT, ge=1, le=65535)


class HttpUpstreamConfig(BaseModel):
    """Connection spec for one upstream streamable-HTTP MCP server (N1)."""

    model_config = ConfigDict(extra="forbid")

    url: str
    headers: dict[str, str] = {}
    auth: OAuthConfig | None = None

    @model_validator(mode="after")
    def _validate(self) -> "HttpUpstreamConfig":
        scheme = urlsplit(self.url).scheme.lower()
        if scheme not in ("http", "https"):
            # The URL is config, not a secret — but echo only the scheme, never
            # the whole URL (it may carry userinfo/query credentials).
            raise ValueError(
                f"url scheme must be http or https, got {scheme or 'none'!r}"
            )
        for name, value in self.headers.items():
            # Catch a malformed reference (`${` with no close) early; a bare
            # literal or a well-formed ${VAR} both pass.
            if "${" in value and not _ENV_REF.search(value):
                raise ValueError(
                    f"header {name!r} has a malformed ${{VAR}} reference"
                )
        return self


# A server entry is classified by field presence: `command` => stdio,
# `url` => http (matches the mcp.json convention and the S2 importer heuristic).
UpstreamConfig = StdioUpstreamConfig | HttpUpstreamConfig


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    default: Decision = Decision.ALLOW
    failure_mode: Literal["closed", "open"] = "closed"
    rules: list[Rule] = []


class DlpOverride(BaseModel):
    """Per-pattern action overrides; unset directions keep the defaults (R7)."""

    model_config = ConfigDict(extra="forbid")

    requests: Literal["block", "allow"] | None = None
    results: Literal["redact", "block", "allow"] | None = None


class DlpConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    overrides: dict[str, DlpOverride] = {}
    # Suite R44: files Claude Code's file tools (Write, Edit, MultiEdit,
    # NotebookEdit, Read) may handle without DLP — test fixtures, sample data.
    # Globs; `~` expands. See dlp.path_is_exempt for the matching rules.
    exempt_paths: list[str] = []

    @model_validator(mode="after")
    def _known_pattern_ids(self) -> "DlpConfig":
        unknown = sorted(set(self.overrides) - PATTERN_IDS)
        if unknown:
            raise ValueError(f"unknown DLP pattern id(s): {', '.join(unknown)}")
        return self

    def request_overrides(self) -> dict[str, str]:
        return {p: o.requests for p, o in self.overrides.items() if o.requests is not None}

    def result_overrides(self) -> dict[str, str]:
        return {p: o.results for p, o in self.overrides.items() if o.results is not None}


# `module:factory` — dotted module path, one colon, identifier factory name.
_IMPORT_SPEC = re.compile(r"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)*:[A-Za-z_]\w*$")


class PluginConfig(BaseModel):
    """One config-declared interceptor plugin (R13).

    `plugin` is an explicit `module:factory` import spec — plugins are never
    auto-discovered (no entry points): the config file is the security
    boundary, and installing a package must not silently insert an
    interceptor. `settings` is passed to the factory as one dict.
    """

    model_config = ConfigDict(extra="forbid")

    plugin: str
    settings: dict[str, object] = {}

    @model_validator(mode="after")
    def _import_spec_shape(self) -> "PluginConfig":
        if not _IMPORT_SPEC.match(self.plugin):
            # The spec string is an import path from the config, not a secret
            # — echoing it is what makes the error actionable.
            raise ValueError(f"{self.plugin!r} is not a 'module:factory' import spec")
        return self


class AuditConfig(BaseModel):
    """The audit: block (S1, R10).

    record="full" additionally records POST-ENFORCEMENT payloads: arguments
    of allowed requests and result content after redaction — never blocked
    traffic. The default records no argument/result values at all.
    """

    model_config = ConfigDict(extra="forbid")

    # JSONL destination; None = stderr alongside the log lines.
    log: str | None = None
    record: Literal["metadata", "full"] = "metadata"


def _route_server_entry(name: str, entry: object) -> object:
    """Guard one raw server entry for stdio (`command`) vs http (`url`) presence.

    Only the *neither* and *both* cases are decided here, with name-only error
    messages (never the entry — env/header values may be secret, Pattern 11).
    Valid entries pass through unchanged for the typed union field to validate
    at the sanitized `_validate_gateway_config` call site.
    """
    if not isinstance(entry, dict):
        return entry
    has_command = "command" in entry
    has_url = "url" in entry
    if has_command and has_url:
        raise ValueError(
            f"server {name!r} declares both 'command' (stdio) and 'url' (http); "
            "pick one"
        )
    if not has_command and not has_url:
        raise ValueError(
            f"server {name!r} must declare either 'command' (stdio) or 'url' (http)"
        )
    # Validate against the one variant presence selected, so the error names the
    # offending field cleanly (a smart Union reports both branches). The
    # ValidationError is rendered sanitized — its raw str() would echo input
    # (Pattern 11), and this is a distinct model_validate call site.
    model = StdioUpstreamConfig if has_command else HttpUpstreamConfig
    try:
        return model.model_validate(entry)
    except ValidationError as exc:
        raise ValueError(f"server {name!r}: {_render_validation_error(exc)}") from exc


class GatewayConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    servers: dict[str, UpstreamConfig]
    # R16: `observe` evaluates and audits everything but blocks/redacts nothing —
    # the zero-risk first deployment. Default `enforce` keeps every existing
    # config's behavior unchanged.
    mode: Literal["enforce", "observe"] = "enforce"

    @model_validator(mode="before")
    @classmethod
    def _classify_servers(cls, data: object) -> object:
        if isinstance(data, dict) and isinstance(data.get("servers"), dict):
            data = {
                **data,
                "servers": {
                    name: _route_server_entry(name, entry)
                    for name, entry in data["servers"].items()
                },
            }
        return data
    policy: PolicyConfig = PolicyConfig()
    dlp: DlpConfig = DlpConfig()
    audit: AuditConfig = AuditConfig()
    plugins: list[PluginConfig] = []
    # Pre-M3 alias for audit.log; normalized below, rejected if both are set.
    audit_log: str | None = None

    @model_validator(mode="after")
    def _normalize_audit_log(self) -> "GatewayConfig":
        if self.audit_log is not None:
            if self.audit.log is not None:
                raise ValueError("set audit.log or audit_log, not both")
            self.audit.log = self.audit_log
        return self


def _render_validation_error(exc: ValidationError) -> str:
    """Render a ValidationError without input_value (Pattern 11) — shared so
    every external-input validation echoes location/type only, never values."""
    return "; ".join(
        f"{'.'.join(str(part) for part in err['loc'])}: {err['msg']}"
        for err in exc.errors(include_input=False, include_url=False)
    )


def _validate_gateway_config(raw: object, source: str) -> GatewayConfig:
    """Validate raw data into a GatewayConfig with a sanitized error.

    Pattern 11 applies per model_validate CALL SITE: the raw ValidationError
    rendering includes input_value, which would echo secrets from env blocks.
    Every validation of external input must go through this helper.
    """
    try:
        return GatewayConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"{source} is not valid: {_render_validation_error(exc)}") from exc


def load_config(path: str | Path) -> GatewayConfig:
    """Load and validate a firewall config. Raises ConfigError with a message
    that says which file and what is wrong — location only, never values."""
    return _load_config_bytes(path)[0]


def _load_config_bytes(path: str | Path) -> tuple[GatewayConfig, bytes]:
    """load_config, plus the exact bytes that were validated."""
    path = Path(path)
    shown = display_path(path)
    try:
        raw_bytes = path.read_bytes()
        raw_text = raw_bytes.decode("utf-8")
    except FileNotFoundError as exc:
        raise ConfigError(f"the config file {shown} does not exist") from exc
    except OSError as exc:
        raise ConfigError(
            f"the config file {shown} cannot be read ({_os_error_detail(exc)})"
        ) from exc
    except UnicodeDecodeError as exc:
        # Position only — never the offending bytes (Pattern 11).
        raise ConfigError(
            f"the config file {shown} is not valid UTF-8 text (byte {exc.start})"
        ) from exc

    try:
        raw = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        # Never interpolate the exception itself: PyYAML marks embed a snippet
        # of the offending source line, which may contain secrets.
        raise ConfigError(
            f"the config file {shown} is not valid YAML: {_yaml_error_detail(exc)}"
        ) from exc

    if not isinstance(raw, dict):
        raise ConfigError(
            f"the config file {shown} is not valid YAML: it must be a set of "
            "`key: value` settings"
        )

    config = _validate_gateway_config(raw, source=f"the config file {shown}")

    for rule in config.policy.rules:
        if (
            rule.server != "*"
            and rule.server != VIRTUAL_SERVER
            and rule.server not in config.servers
        ):
            raise ConfigError(
                f"the config file {shown} is not valid: rule {rule.name!r} names the "
                f"server {rule.server!r}, which is not listed under `servers`"
            )
    return config, raw_bytes


# -- last version that loaded (suite R49) ------------------------------------
# A typo in the config must not switch the firewall off (observe) or block every
# tool call (enforce). Each successful load in the hook or gateway keeps a copy
# beside the config; when the config stops loading, that copy is used instead.


def last_good_path(path: str | Path) -> Path:
    path = Path(path)
    return path.with_name(f"{path.name}.last-good")


def remember_good(path: str | Path, current: bytes) -> None:
    """Keep a private copy of a config that has just loaded: `current` is the
    exact bytes that were validated — never a second read, which could pick up
    a half-saved file. Rewritten only when the content changed; never raises —
    a copy that cannot be written only means there is nothing to fall back to."""
    path = Path(path)
    target = last_good_path(path)
    try:
        try:
            if target.read_bytes() == current:
                return
        except OSError:
            pass
        tmp = target.with_name(f"{target.name}.{os.getpid()}.tmp")
        # O_EXCL|O_NOFOLLOW: a file or symlink planted at the predictable temp name must
        # never be written through (cold review of the tollbooth backport, 2026-11-30).
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(current)
            os.replace(tmp, target)
        finally:
            if tmp.exists():
                tmp.unlink()
    except OSError:
        return


def load_config_or_last_good(path: str | Path) -> tuple[GatewayConfig, ConfigError | None]:
    """(config, None) when `path` loads — and its copy is refreshed. When it
    does not, (the last version that loaded, why the current one does not).
    Raises the original ConfigError when there is no usable copy."""
    try:
        config, validated = _load_config_bytes(path)
    except ConfigError as exc:
        try:
            return load_config(last_good_path(path)), exc
        except ConfigError:
            pass
        raise
    remember_good(path, validated)
    return config, None


def config_health(path: str | Path) -> tuple[str, str]:
    """How a firewall config is doing, for `gatehouse status`:

    ("ok", "")                — it loads;
    ("using-last-good", why)  — it does not load, the last version that did is in use;
    ("broken", why)           — it does not load and there is nothing to fall back to.

    `why` is the load error in plain words (file and location, never values).
    Read-only: never writes the copy."""
    try:
        load_config(path)
        return "ok", ""
    except ConfigError as exc:
        why = str(exc)
    try:
        load_config(last_good_path(path))
    except ConfigError:
        return "broken", why
    return "using-last-good", why


def import_client_config(path: str | Path) -> tuple[GatewayConfig, list[str]]:
    """Build a starter gateway config from an MCP client config (S2).

    Accepts the `mcpServers` (Claude Desktop / .mcp.json) or `servers`
    (VS Code mcp.json) layout. `command` entries import as stdio upstreams and
    `url` entries as HTTP upstreams (N1, carrying any `headers`). Returns the
    validated config plus the names of skipped entries (neither command nor url).
    """
    path = Path(path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(
            f"cannot read {display_path(path)} ({_os_error_detail(exc)})"
        ) from exc
    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        # JSONDecodeError messages are coordinates only — safe to interpolate.
        raise ConfigError(f"{display_path(path)} is not valid JSON: {exc}") from exc

    # `or` (not .get default) so an empty mcpServers falls through to servers.
    entries = (raw.get("mcpServers") or raw.get("servers")) if isinstance(raw, dict) else None
    if not isinstance(entries, dict) or not entries:
        raise ConfigError(
            f"no MCP servers found in {path}: expected a non-empty "
            "'mcpServers' or 'servers' mapping"
        )

    servers: dict[str, dict] = {}
    skipped: list[str] = []
    for name, entry in entries.items():
        if not isinstance(entry, dict):
            skipped.append(name)
        elif "command" in entry:
            servers[name] = {
                "command": entry["command"],
                "args": entry.get("args", []),
                "env": entry.get("env", {}),
            }
        elif "url" in entry:
            servers[name] = {
                "url": entry["url"],
                "headers": entry.get("headers", {}),
            }
        else:
            skipped.append(name)
    if not servers:
        raise ConfigError(
            f"no MCP servers in {path}: all entries lack a 'command' or 'url'"
        )

    config = _validate_gateway_config(
        {
            # Permissive starter: everything allowed, DLP on — tighten from here.
            "servers": servers,
            "policy": {"default": "allow", "rules": []},
            "dlp": {"enabled": True},
        },
        source=f"the server list in {display_path(path)}",
    )
    return config, skipped


def render_starter_yaml(config: GatewayConfig) -> str:
    """Serialize an imported starter config as commented YAML.

    Keys are rendered explicitly (not via model_dump) so the security knobs
    a user should tune — default decision, failure mode, dlp — stay visible
    even at their default values.
    """
    servers = {}
    for name, spec in config.servers.items():
        entry: dict[str, object] = {}
        if isinstance(spec, StdioUpstreamConfig):
            entry["command"] = spec.command
            if spec.args:
                entry["args"] = spec.args
            if spec.env:
                entry["env"] = spec.env
        else:  # HttpUpstreamConfig
            entry["url"] = spec.url
            if spec.headers:
                entry["headers"] = spec.headers
        servers[name] = entry
    data = {
        "servers": servers,
        "policy": {
            "default": str(config.policy.default),
            "failure_mode": config.policy.failure_mode,
            "rules": [],
        },
        "dlp": {"enabled": config.dlp.enabled},
    }
    body = yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
    return (
        "# gatehouse gateway config — generated by `gatehouse gateway import`\n"
        "# Starter policy is permissive (default: allow) with DLP enabled.\n"
        "# Add deny/require-approval rules under policy.rules to tighten.\n"
        f"{body}"
    )


def config_dir_for(home: Path, env: Mapping[str, str]) -> Path:
    """Where `gatehouse setup` keeps per-client configs and the shared audit log
    (R17/R18): `$XDG_CONFIG_HOME/gatehouse`, else `<home>/.config/gatehouse`."""
    # Per the XDG spec a relative value is invalid and ignored — honoring it
    # would put secret-bearing configs in the cwd and write paths into client
    # configs that no shell will ever expand (Cursor/Desktop spawn directly).
    base = env.get("XDG_CONFIG_HOME") or ""
    if not os.path.isabs(base):
        base = str(home / ".config")
    return Path(base) / "gatehouse"


def default_config_dir() -> Path:
    return config_dir_for(Path.home(), os.environ)


def default_audit_log() -> Path:
    """The shared audit log every config `gatehouse setup` writes appends to."""
    return default_config_dir() / "audit.jsonl"


def gateway_version() -> str:
    """Version of the running gateway, for the audit session-start event (R9).

    The DISTRIBUTION is `mcp-tollbooth` (the short name was taken on PyPI); the
    import package is `tollbooth`. `importlib.metadata` keys off the distribution
    name — querying `tollbooth` here raised PackageNotFoundError, so every
    session-start recorded "unknown" (backlog D2). Shared by the gateway
    (`main`) and hook (`hook`) paths.
    """
    try:
        return version("agent-gatehouse")
    except PackageNotFoundError:  # running from a source tree without install
        return "unknown"


def config_digest(config: GatewayConfig) -> str:
    """SHA-256 over the canonical config dump: proves WHICH config was in
    force (R9) without recording contents — env blocks carry secrets."""
    # `mode` is left out at its default so an enforcing config hashes exactly
    # as it did before the field existed — an upgrade must not read as a
    # swapped policy. Observe mode IS a different security posture, so it
    # changes the digest.
    exclude = {"mode"} if config.mode == "enforce" else None
    dumped = config.model_dump(mode="json", exclude=exclude)
    # Same rule for fields added since: absent-by-default settings do not move
    # the digest of a config that never used them.
    if not dumped["dlp"]["exempt_paths"]:
        del dumped["dlp"]["exempt_paths"]
    for rule in dumped["policy"]["rules"]:
        if rule["description"] is None:
            del rule["description"]
    canonical = json.dumps(dumped, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# The suite's single executable. Clients run the gateway as `gatehouse gateway run -c …`
# and Claude Code runs the adapter as `gatehouse hook pre|post …`.
BINARY = "gatehouse"
GATEWAY_RUN_ARGS = ("gateway", "run")


def _gateway_command() -> str:
    """Absolute path to the gatehouse binary, for the emitted client config.

    MCP clients spawn servers with a minimal environment — a venv-installed
    `gatehouse` is not on their PATH, so a bare command name would not start.
    Resolution prefers the binary next to the running interpreter: `which` could
    find a different (stale) install earlier on PATH.
    """
    argv0 = Path(sys.argv[0])
    if argv0.name == BINARY and argv0.exists():
        return str(argv0.absolute())
    sibling = Path(sys.prefix) / "bin" / BINARY
    if sibling.exists():
        return str(sibling)
    found = shutil.which(BINARY)
    return found or BINARY


def emit_client_config(path: str | Path) -> dict:
    """Build the MCP client config block routing the client through the gateway.

    Validates the gateway config first so we never emit a pointer to a broken setup.
    """
    path = Path(path)
    load_config(path)
    return {
        "mcpServers": {
            BINARY: {
                "command": _gateway_command(),
                "args": [*GATEWAY_RUN_ARGS, "-c", str(path.resolve())],
            }
        }
    }
