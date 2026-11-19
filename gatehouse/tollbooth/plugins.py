"""Plugin loading: config-declared interceptors (R13).

Plugins are explicit `module:factory` import specs from tollbooth.yaml —
never auto-discovered entry points: installing a package must not silently
insert an interceptor into the pipeline. Every load failure aborts startup
(fail-fast) naming the plugin; messages carry exception TYPES only, since
arbitrary exception text may echo settings values (Pattern 11).
"""

import logging
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path

from gatehouse.tollbooth.config import ConfigError, GatewayConfig, PluginConfig, display_path
from gatehouse.tollbooth.dlp import DlpRequestInterceptor, DlpResultInterceptor
from gatehouse.tollbooth.pipeline import PolicyInterceptor, RequestInterceptor, ResultInterceptor
from gatehouse.tollbooth.policy import Surface

log = logging.getLogger(__name__)

# Built-in interceptor names: a plugin shadowing one would make audit
# reason_ids (e.g. "interceptor-failure:policy") ambiguous.
RESERVED_NAMES = frozenset({"policy", "dlp-request", "dlp-result"})


@dataclass(frozen=True)
class PluginSet:
    """Loaded plugin interceptors per pipeline path, in declared order."""

    request: tuple[RequestInterceptor, ...] = ()
    result: tuple[ResultInterceptor, ...] = ()


def _instantiate(spec: PluginConfig) -> object:
    module_name, _, factory_name = spec.plugin.partition(":")
    try:
        module = import_module(module_name)
    except Exception as exc:
        # The error's TYPE goes to the log; its text may echo settings (Pattern 11).
        log.error("plugin %r: import raised %s", spec.plugin, type(exc).__name__)
        why = (
            f"Python cannot find the module {module_name!r} — is it installed, or on PYTHONPATH?"
            if isinstance(exc, ImportError)
            else "it raised an error while loading"
        )
        raise ConfigError(f"plugin {spec.plugin!r} could not be imported: {why}") from exc
    factory = getattr(module, factory_name, None)
    if not callable(factory):
        raise ConfigError(
            f"plugin {spec.plugin!r}: {module_name!r} has no function named {factory_name!r}"
        )
    try:
        return factory(dict(spec.settings))
    except Exception as exc:
        log.error("plugin %r: factory raised %s", spec.plugin, type(exc).__name__)
        raise ConfigError(
            f"plugin {spec.plugin!r} could not be set up: {factory_name!r} raised an "
            "error — check the plugin's `settings`"
        ) from exc


def build_interceptors(
    config: GatewayConfig,
    *,
    surface: Surface = "gateway",
    config_path: str | Path | None = None,
) -> tuple[list[RequestInterceptor], list[ResultInterceptor]]:
    """Assemble both pipeline paths from config — the ONE place stage order
    is defined, shared by the gateway and the hook adapter (R15) so the two
    entry points can't drift: policy, then DLP, then plugins (R13).

    surface / config_path only shape the WORDING of a block (who reads it,
    which file to edit) — never a decision."""
    config_hint = display_path(config_path) if config_path is not None else None
    request: list[RequestInterceptor] = [
        PolicyInterceptor(
            rules=config.policy.rules, default=config.policy.default,
            surface=surface, config_hint=config_hint,
        )
    ]
    result: list[ResultInterceptor] = []
    if config.dlp.enabled:
        # Policy first (cheap, names rules), then DLP scans what policy allowed.
        exempt = config.dlp.exempt_paths
        request.append(
            DlpRequestInterceptor(
                config.dlp.request_overrides(),
                exempt_paths=exempt, surface=surface, config_hint=config_hint,
            )
        )
        result.append(DlpResultInterceptor(config.dlp.result_overrides(), exempt_paths=exempt))
    # Plugins last: they tighten after built-ins, never pre-empt them.
    plugin_set = load_plugins(config.plugins)
    request.extend(plugin_set.request)
    result.extend(plugin_set.result)
    return request, result


def load_plugins(specs: list[PluginConfig]) -> PluginSet:
    """Instantiate all declared plugins or raise ConfigError on the first bad one."""
    request: list[RequestInterceptor] = []
    result: list[ResultInterceptor] = []
    taken: set[str] = set(RESERVED_NAMES)
    for spec in specs:
        interceptor = _instantiate(spec)
        name = getattr(interceptor, "name", None)
        if not isinstance(name, str) or not name:
            raise ConfigError(f"plugin {spec.plugin!r}: interceptor has no usable 'name'")
        if name in taken:
            raise ConfigError(
                f"plugin {spec.plugin!r}: interceptor name {name!r} collides with "
                "a built-in or another plugin"
            )
        taken.add(name)
        handles_request = callable(getattr(interceptor, "check_request", None))
        handles_result = callable(getattr(interceptor, "check_result", None))
        if not handles_request and not handles_result:
            raise ConfigError(
                f"plugin {spec.plugin!r}: interceptor {name!r} implements "
                "neither check_request nor check_result"
            )
        if handles_request:
            request.append(interceptor)
        if handles_result:
            result.append(interceptor)
    return PluginSet(request=tuple(request), result=tuple(result))
