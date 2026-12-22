"""IQR: is the current count above the upper fence Q3 + k * IQR?"""
import numpy as np


def detect(history, current, multiplier=1.5):
    q1, q3 = np.percentile(np.asarray(history, dtype=float), [25, 75])
    fence = q3 + multiplier * max(q3 - q1, 1.0)
    return bool(current > fence), f"IQR: {current} > fence {fence:.1f}"
