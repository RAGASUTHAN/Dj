"""Combine the three detectors into an explainable risk score (0-3)."""
from dataclasses import dataclass

from detection import ewma, iqr, zscore

LEVELS = ("Normal", "Suspicious", "High Risk", "Critical")


@dataclass
class Result:
    count: int
    warming_up: bool
    zscore: bool = False
    ewma: bool = False
    iqr: bool = False
    reason: str = ""

    @property
    def triggers(self):
        return int(self.zscore) + int(self.ewma) + int(self.iqr)

    @property
    def level(self):
        return LEVELS[self.triggers]


def evaluate(history, current, cfg):
    """history = request counts of completed windows; current = this window's count."""
    active = sum(1 for value in history if value > 0)
    if len(history) < cfg.MIN_HISTORY_WINDOWS or active < cfg.MIN_ACTIVE_WINDOWS:
        return Result(current, True, reason="Warm-up: insufficient history")
    if current < cfg.MIN_REQUESTS:
        return Result(current, False, reason="Below minimum request count")
    z_hit, z_why = zscore.detect(history, current, cfg.ZSCORE_THRESHOLD)
    e_hit, e_why = ewma.detect(history, current, cfg.EWMA_ALPHA, cfg.EWMA_L)
    i_hit, i_why = iqr.detect(history, current, cfg.IQR_MULTIPLIER)
    reasons = [why for hit, why in ((z_hit, z_why), (e_hit, e_why), (i_hit, i_why)) if hit]
    return Result(current, False, z_hit, e_hit, i_hit, "; ".join(reasons) or "Within baseline")
