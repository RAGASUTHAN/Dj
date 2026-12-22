"""EWMA: compare the current count with an exponentially weighted baseline."""
import numpy as np


def detect(history, current, alpha=0.3, width=3.0):
    mean, variance = float(history[0]), 0.0
    for value in history[1:]:
        diff = value - mean
        mean += alpha * diff
        variance = (1 - alpha) * (variance + alpha * diff * diff)
    limit = mean + width * max(float(np.sqrt(variance)), 1.0)
    return bool(current > limit), f"EWMA: {current} > limit {limit:.1f}"
