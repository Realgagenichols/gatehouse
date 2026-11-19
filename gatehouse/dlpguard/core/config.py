"""Policy configuration loader for dlpguard.

The :class:`Policy` dataclass is the single source of truth for everything that
used to be hard-coded or read from environment variables: tier display labels,
per-tier handling messages, the default tier when nothing matches, which rule
packs are enabled, and any extra rule directories to load.

Policies are loaded from a TOML file. The discovery order is:

1. The explicit ``path`` argument to :func:`load_policy`
2. The ``GATEHOUSE_DLP_CONFIG`` environment variable
3. The ``DLPGUARD_CONFIG`` environment variable (pre-suite name, still honoured)
4. ``~/.config/gatehouse/dlp-policy.toml``, then ``~/.config/gatehouse/policy.toml``

The policy file is security-sensitive: it can switch rule packs off and its
``extra_dirs`` are imported as Python on every classification.

Missing files, parse errors, and unknown keys all fall back to the built-in
defaults — :func:`load_policy` SHALL never raise. Unknown tier names or unknown
rule pack names produce ``logger.warning`` records so users can spot typos.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

from gatehouse.dlpguard.core.models import Tier

logger = logging.getLogger(__name__)


# Default tier display labels. Keys match the :class:`Tier` enum names
# (RESTRICTED, CONFIDENTIAL, INTERNAL, PUBLIC).
DEFAULT_TIER_LABELS: dict[str, str] = {
    "RESTRICTED": "Restricted",
    "CONFIDENTIAL": "Confidential",
    "INTERNAL": "Internal",
    "PUBLIC": "Public",
}

# Default handling requirements per tier. Moved here from
# ``dlpguard.core.report`` so reports are policy-driven. Text is intentionally
# generic — organisations SHOULD override these via policy.toml to match their
# own data classification policy.
DEFAULT_HANDLING_REQUIREMENTS: dict[str, list[str]] = {
    "RESTRICTED": [
        "Must NOT be input into any AI tool under any circumstances",
        "All available data protection controls required",
        "Access severely limited — clear business need required",
        "Encrypt at rest and in transit",
        "Follow your organization's data classification policy"
        " (e.g., GLBA/PCI/HIPAA requirements as applicable)",
    ],
    "CONFIDENTIAL": [
        "May only be input into approved AI tools within an approved tenant",
        "Must NOT be input into AI features within unapproved third-party vendor platforms",
        "Access restricted to a limited set of employees based on role,"
        " seniority, or business need",
    ],
    "INTERNAL": [
        "May be input into approved AI tools and approved third-party vendor platforms",
        "Must NOT be input into unapproved applications or vendors",
        "Intended to stay private to your organization",
    ],
    "PUBLIC": [
        "May be disclosed to any entity or person within or outside the organization",
        "Integrity must be maintained — vet content before publishing",
    ],
}

# Default rule packs enabled when no config is supplied. Mirrors
# ``dlpguard.rules.CORE_PACKS`` to preserve the original engine behaviour.
DEFAULT_ENABLED_PACKS: frozenset[str] = frozenset(
    {"pii", "credentials", "payment_cards", "files", "structure"},
)


@dataclass
class Policy:
    """In-memory representation of a dlpguard policy.

    The dataclass is intentionally a plain Python container — TOML parsing,
    validation, and warnings live in :func:`load_policy`. Any code that needs
    a policy can construct one directly for tests.
    """

    tier_labels: dict[str, str] = field(
        default_factory=lambda: dict(DEFAULT_TIER_LABELS),
    )
    handling_requirements: dict[str, list[str]] = field(
        default_factory=lambda: {k: list(v) for k, v in DEFAULT_HANDLING_REQUIREMENTS.items()},
    )
    default_tier: Tier = Tier.CONFIDENTIAL
    enabled_packs: set[str] = field(
        default_factory=lambda: set(DEFAULT_ENABLED_PACKS),
    )
    extra_rule_dirs: list[Path] = field(default_factory=list)


CONFIG_ENV_VARS: tuple[str, ...] = ("GATEHOUSE_DLP_CONFIG", "DLPGUARD_CONFIG")
DEFAULT_POLICY_NAMES: tuple[str, ...] = ("dlp-policy.toml", "policy.toml")


def config_dir() -> Path:
    """The suite's config directory: ``$XDG_CONFIG_HOME/gatehouse``, else
    ``~/.config/gatehouse`` — the same rule self-protection guards (a relative XDG value is
    invalid per the spec and ignored)."""
    base = os.environ.get("XDG_CONFIG_HOME") or ""
    return (Path(base) if os.path.isabs(base) else Path.home() / ".config") / "gatehouse"


def default_policy_path() -> Path:
    """The policy file that would be loaded with no argument and no env override."""
    candidates = [config_dir() / name for name in DEFAULT_POLICY_NAMES]
    return next((p for p in candidates if p.exists()), candidates[0])


def _default_policy() -> Policy:
    """Return a fresh :class:`Policy` with all default values."""
    return Policy()


def load_policy(path: Path | None = None) -> Policy:
    """Load a policy from TOML, or return defaults.

    Lookup order: explicit ``path`` arg, then the ``GATEHOUSE_DLP_CONFIG`` env
    var, then ``DLPGUARD_CONFIG``, then ``~/.config/gatehouse/dlp-policy.toml``.

    Missing files and parse errors silently fall back to the default policy
    (a warning is logged on parse error). Unknown keys/tier names log a
    warning but do not stop loading.
    """
    if path is None:
        env_path = next((os.environ[v] for v in CONFIG_ENV_VARS if os.environ.get(v)), None)
        path = Path(env_path).expanduser() if env_path else default_policy_path()
    else:
        path = Path(path).expanduser()

    if not path.exists():
        logger.debug("No config file at %s, using defaults", path)
        return _default_policy()

    # Lazy-import the TOML parser only when we actually need it.
    # On bare system Python (3.9/3.10) without `tomli` installed, this lets
    # the rest of dlpguard work without a hard ImportError at module load.
    try:
        try:
            import tomllib  # Python 3.11+
        except ModuleNotFoundError:
            import tomli as tomllib  # type: ignore[no-redef]
    except ImportError:
        logger.warning(
            "Cannot read %s: neither tomllib (Python 3.11+) nor tomli is installed; "
            "using defaults",
            path,
        )
        return _default_policy()

    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except Exception as e:
        logger.warning(
            "Failed to parse policy config %s: %s — using defaults",
            path, e,
        )
        return _default_policy()

    return _build_policy_from_dict(data)


def _build_policy_from_dict(data: dict) -> Policy:
    """Translate a parsed TOML dict into a :class:`Policy`.

    Unknown tiers/keys produce warnings but never raise. The function starts
    from a default policy and overlays whatever the config supplies.
    """
    policy = _default_policy()

    # [tiers] table — label overrides plus the optional [tiers.handling] subtable.
    tiers = data.get("tiers", {})
    if isinstance(tiers, dict):
        for tier_name, value in tiers.items():
            if tier_name == "handling":
                # Handled below — tables show up as nested dicts.
                continue
            if tier_name not in DEFAULT_TIER_LABELS:
                logger.warning(
                    "Unknown tier in [tiers]: %s. Known tiers: %s",
                    tier_name, list(DEFAULT_TIER_LABELS),
                )
                continue
            if isinstance(value, str):
                policy.tier_labels[tier_name] = value

        handling = tiers.get("handling", {})
        if isinstance(handling, dict):
            for tier_name, hcfg in handling.items():
                if tier_name not in DEFAULT_TIER_LABELS:
                    logger.warning(
                        "Unknown tier in [tiers.handling]: %s. Known tiers: %s",
                        tier_name, list(DEFAULT_TIER_LABELS),
                    )
                    continue
                if isinstance(hcfg, dict):
                    warnings = hcfg.get("warnings")
                    if isinstance(warnings, list):
                        policy.handling_requirements[tier_name] = [
                            str(w) for w in warnings if isinstance(w, str)
                        ]

    # [rules] table — pack enablement and extra dirs.
    rules = data.get("rules", {})
    if isinstance(rules, dict):
        enabled = rules.get("enabled")
        if isinstance(enabled, list):
            policy.enabled_packs = {str(x) for x in enabled if isinstance(x, str)}
        extra = rules.get("extra_dirs")
        if isinstance(extra, dict):
            paths = extra.get("paths", [])
            if isinstance(paths, list):
                policy.extra_rule_dirs = [
                    Path(p).expanduser() for p in paths if isinstance(p, str)
                ]
        elif isinstance(extra, list):
            # Allow `extra_dirs = ["/path"]` shorthand too.
            policy.extra_rule_dirs = [
                Path(p).expanduser() for p in extra if isinstance(p, str)
            ]

    # [engine] table — default tier override.
    engine_cfg = data.get("engine", {})
    if isinstance(engine_cfg, dict):
        dt = engine_cfg.get("default_tier")
        if isinstance(dt, str):
            try:
                policy.default_tier = Tier[dt.upper()]
            except KeyError:
                logger.warning(
                    "Unknown default_tier: %s — keeping %s",
                    dt, policy.default_tier.name,
                )

    return policy
