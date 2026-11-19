"""Detector registry — D1–D7 register here as they are implemented (R23)."""

from __future__ import annotations

from gatehouse.frisk.core.detectors.d1_injection import InstructionInjection
from gatehouse.frisk.core.detectors.d2_hidden import HiddenContent
from gatehouse.frisk.core.detectors.d3_sensitive_params import SensitiveParams
from gatehouse.frisk.core.detectors.d4_scope import ScopeMismatch
from gatehouse.frisk.core.detectors.d5_shadowing import Shadowing
from gatehouse.frisk.core.detectors.d7_hygiene import MetadataHygiene
from gatehouse.frisk.core.engine import Detector

# D6 (rug-pull) is not a definition detector: it lives in the lockfile/verify layer.
ALL_DETECTORS: list[Detector] = [
    InstructionInjection(),
    HiddenContent(),
    SensitiveParams(),
    ScopeMismatch(),
    Shadowing(),
    MetadataHygiene(),
]
