"""Z-score: how many standard deviations is the current count above the mean?"""
import numpy as np


def detect(history, current, threshold=3.0):
    data = np.asarray(history, dtype=float)
    mean = data.mean()
    std = max(data.std(), 1.0)  # floor avoids divide-by-zero on flat traffic
    z = (current - mean) / std
    return bool(z > threshold), f"Z-score {z:.1f} > {threshold} (mean {mean:.1f})"
