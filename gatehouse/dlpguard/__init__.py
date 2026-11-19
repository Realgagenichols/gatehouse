"""dlpguard — the suite's read guard: rule-pack file classification."""
from gatehouse.dlpguard.guard import ReadVerdict, Reason, evaluate_read

__all__ = ["ReadVerdict", "Reason", "evaluate_read"]
