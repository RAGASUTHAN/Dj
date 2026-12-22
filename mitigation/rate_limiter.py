"""Sliding-window rate limiter (returns HTTP 429; it does not create a block)."""
import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, limit, seconds, clock=time.time):
        self.limit, self.seconds, self.clock = limit, seconds, clock
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key):
        with self.lock:
            now = self.clock()
            queue = self.hits[key]
            while queue and queue[0] <= now - self.seconds:
                queue.popleft()
            if len(queue) >= self.limit:
                return False  # rejected hits are not stored, so memory stays bounded
            queue.append(now)
            return True

    def reset(self, key):
        with self.lock:
            self.hits.pop(key, None)

    def prune(self):
        with self.lock:
            cutoff = self.clock() - self.seconds
            for key in [k for k, q in self.hits.items() if not q or q[-1] <= cutoff]:
                del self.hits[key]
