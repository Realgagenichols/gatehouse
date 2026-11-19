"""Pluggable rule-pack loader.

Built-in packs live in `dlpguard/rules/*.py` and each one exports a
``RULES = [DetectionRule(...), ...]`` list. Industry packs (healthcare,
financial) are *opt-in* — by default only the core packs are loaded.

Phase 3 will replace the local ``PackConfig`` shape with the full ``Policy``
dataclass from ``dlpguard.core.config``. ``load_rules`` is written so that
either type works as long as it exposes ``enabled_packs`` and
``extra_rule_dirs``.
"""
from __future__ import annotations

import importlib
import importlib.util
import logging
from dataclasses import dataclass, field
from pathlib import Path

from gatehouse.dlpguard.core.models import DetectionRule

logger = logging.getLogger(__name__)

# Core packs are loaded by default. Industry packs require explicit opt-in
# through policy.toml so org-specific terminology doesn't fire false positives
# in projects that don't deal with those domains.
CORE_PACKS: tuple[str, ...] = ("pii", "credentials", "payment_cards", "files", "structure")
INDUSTRY_PACKS: tuple[str, ...] = ("healthcare", "financial")
BUILTIN_PACKS: tuple[str, ...] = CORE_PACKS + INDUSTRY_PACKS
DEFAULT_ENABLED: frozenset[str] = frozenset(CORE_PACKS)


@dataclass
class PackConfig:
    """Minimal policy shape the rule loader needs.

    Phase 3 will widen this into ``dlpguard.core.config.Policy``; until then
    this lightweight dataclass keeps the loader independent of config plumbing.
    """

    enabled_packs: set[str] = field(default_factory=lambda: set(DEFAULT_ENABLED))
    extra_rule_dirs: list[Path] = field(default_factory=list)


def load_rules(policy: PackConfig | None = None) -> list[DetectionRule]:
    """Return the merged rule list from all enabled packs and extra directories.

    If ``policy`` is None the built-in default (core packs only, no extras) is
    used — this preserves the original engine behaviour.
    """
    if policy is None:
        policy = PackConfig()

    # Warn on typos so misconfiguration doesn't silently degrade detection
    unknown = set(policy.enabled_packs) - set(BUILTIN_PACKS)
    if unknown:
        logger.warning(
            "Unknown rule pack(s) in enabled_packs: %s. Known packs: %s",
            sorted(unknown), list(BUILTIN_PACKS),
        )

    rules: list[DetectionRule] = []

    # Built-in packs
    for pack_name in BUILTIN_PACKS:
        if pack_name not in policy.enabled_packs:
            continue
        module = importlib.import_module(f"gatehouse.dlpguard.rules.{pack_name}")
        pack_rules = getattr(module, "RULES", None)
        if pack_rules is None:
            logger.warning("Built-in pack %s does not export RULES", pack_name)
            continue
        rules.extend(pack_rules)
        logger.debug("Loaded built-in pack %s with %d rules", pack_name, len(pack_rules))

    # Extra directories
    for extra_dir in policy.extra_rule_dirs:
        rules.extend(_load_extra_dir(extra_dir))

    logger.debug("Loaded %d detection rules from %d enabled packs",
                len(rules), len(policy.enabled_packs))
    return rules


def _load_extra_dir(extra_dir: Path) -> list[DetectionRule]:
    """Discover and import every ``*.py`` module under ``extra_dir`` and collect their RULES."""
    rules: list[DetectionRule] = []
    extra_dir = Path(extra_dir).expanduser()
    if not extra_dir.is_dir():
        logger.warning("Extra rule directory does not exist: %s", extra_dir)
        return rules

    for py_file in sorted(extra_dir.glob("*.py")):
        if py_file.name.startswith("_"):
            continue
        module_name = f"_dlpguard_extra_{py_file.stem}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, py_file)
            if spec is None or spec.loader is None:
                logger.warning("Could not load spec for %s", py_file)
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception as exc:
            logger.warning("Failed to import extra rule pack %s: %s", py_file, exc)
            continue

        pack_rules = getattr(module, "RULES", None)
        if pack_rules is None:
            logger.warning("Extra rule module %s does not export RULES", py_file)
            continue
        rules.extend(pack_rules)
        logger.debug("Loaded extra pack %s with %d rules", py_file.name, len(pack_rules))

    return rules
